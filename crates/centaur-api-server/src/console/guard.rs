//! The unified authorization layer.
//!
//! Every credential maps to an [`AuthenticatedCaller`] (an identity plus a set
//! of [`Capability`] values), and every route declares the capability it
//! requires. The builder in this module is the only way to add a route, so a
//! route cannot be registered without a declaration.
//!
//! The old `ConsoleRoutes`, `BearerRoutes`, and `SandboxRoutes` guards are
//! gone. A path no longer decides which credential type is accepted: the guard
//! tries the sandbox token, a Console API key, api-rs's service credentials,
//! and (on Console routes, when no `Authorization` header is present) the
//! Console session cookie. The route's required capability's [`Surface`] only
//! selects the wording of an unauthenticated/forbidden response, which keeps
//! the browser and operator contracts stable.
//!
//! Browser rules that stay Console-specific:
//! - a disabled account is rejected and its cookie reset;
//! - an unsafe cookie-authenticated request must carry the exact Console
//!   Origin;
//! - an `Authorization` header is never mixed with a cookie session.
//!
//! A session OAuth access token ([`CallerClass::User`]) is a user's delegation
//! to a confidential client. Beyond its scopes it reaches only the session
//! operations in [`user_route_allowed`], only thread keys in its own
//! `user:<principal oid>:` namespace, and only sessions whose persisted
//! `iron_control_principal` is exactly its principal. Its grant, user, and
//! client are re-checked live on every request.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Router,
    extract::{FromRequestParts, MatchedPath, Request, State},
    http::{
        HeaderMap, Method, StatusCode,
        header::{AUTHORIZATION, SET_COOKIE},
        request::Parts,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::MethodRouter,
};
use centaur_console_db::{ConsoleUser, ConsoleUserStatus, find_console_api_key, find_console_user};
use sha2::{Digest, Sha256};

use crate::{
    ApiError, AppState,
    auth::{AuthenticatedCaller, CallerClass, Capability, Surface},
    console::{
        http::{ConsoleError, request_origin},
        sandbox::{
            SandboxAuthentication, SandboxContext, SandboxJwtConfig, authenticate_sandbox,
            bearer_token,
        },
        session_cookie::ConsoleSession,
    },
    console_session::ConsoleSessionConfig,
};

/// The effective Console user a cookie session or delegated sandbox token
/// authenticated. Kept as its own extension so handlers keep extracting
/// `ConsoleUser`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SandboxDelegated;

impl FromRequestParts<AppState> for SandboxDelegated {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().copied().ok_or_else(|| {
            ApiError::Internal("console authorization did not mark a delegated caller".to_owned())
        })
    }
}

/// A caller authorized by a Console API key whose owner is an active admin.
#[derive(Clone, Debug)]
pub(crate) struct BearerUser(pub(crate) ConsoleUser);

/// The `ApiKey` row that authenticated the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BearerApiKey(pub(crate) i64);

impl FromRequestParts<AppState> for BearerUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().cloned().ok_or_else(|| {
            ApiError::Internal("bearer authorization did not attach a user".to_owned())
        })
    }
}

impl FromRequestParts<AppState> for BearerApiKey {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().copied().ok_or_else(|| {
            ApiError::Internal("bearer authorization did not attach an API key".to_owned())
        })
    }
}

/// What a route requires. Console routes use one capability for every method; a
/// path whose methods differ (api-rs's session and workflow routes) declares
/// them method by method.
#[derive(Clone)]
enum RoutePolicy {
    Any(Capability),
    Either(Capability, Capability),
    Methods(Arc<BTreeMap<Method, Capability>>),
}

impl RoutePolicy {
    fn capability(&self, method: &Method) -> Option<RequiredCapability> {
        let (primary, alternative) = match self {
            Self::Any(capability) => (*capability, None),
            Self::Either(primary, alternative) => (*primary, Some(*alternative)),
            Self::Methods(capabilities) => (*capabilities.get(method)?, None),
        };
        Some(RequiredCapability {
            primary,
            alternative,
        })
    }
}

#[derive(Clone, Copy)]
struct RequiredCapability {
    primary: Capability,
    alternative: Option<Capability>,
}

impl RequiredCapability {
    fn permits(self, caller: &AuthenticatedCaller) -> bool {
        caller.has_capability(self.primary)
            || self
                .alternative
                .is_some_and(|capability| caller.has_capability(capability))
    }
}

#[derive(Clone)]
struct RouteGuard {
    state: AppState,
    policy: RoutePolicy,
}

/// The only route builder. Every method names the capability the route
/// requires; the guard is attached with it.
pub(crate) struct GuardedRoutes {
    state: AppState,
    router: Router<AppState>,
}

impl GuardedRoutes {
    pub(crate) fn new(state: AppState) -> Self {
        Self {
            state,
            router: Router::new(),
        }
    }

    /// Adds a route with one capability for every method.
    pub(crate) fn capability(
        self,
        path: &str,
        route: MethodRouter<AppState>,
        capability: Capability,
    ) -> Self {
        self.with_policy(path, route, RoutePolicy::Any(capability))
    }

    /// Adds a route accessible with either capability on the same surface.
    pub(crate) fn either_capability(
        self,
        path: &str,
        route: MethodRouter<AppState>,
        first: Capability,
        second: Capability,
    ) -> Self {
        assert_eq!(first.surface(), second.surface());
        self.with_policy(path, route, RoutePolicy::Either(first, second))
    }

    /// Adds a route whose methods require different capabilities. Every method
    /// in the method router must appear in `capabilities`; an undeclared method
    /// is denied.
    pub(crate) fn methods(
        self,
        path: &str,
        route: MethodRouter<AppState>,
        capabilities: impl IntoIterator<Item = (Method, Capability)>,
    ) -> Self {
        let policy = RoutePolicy::Methods(Arc::new(capabilities.into_iter().collect()));
        self.with_policy(path, route, policy)
    }

    /// A `/api/v1/console` route available to any active Console user.
    pub(crate) fn console_user(self, path: &str, route: MethodRouter<AppState>) -> Self {
        self.capability(path, route, Capability::ConsoleUser)
    }

    /// A `/api/v1/console` route available to active and pending users.
    pub(crate) fn console_pending(self, path: &str, route: MethodRouter<AppState>) -> Self {
        self.capability(path, route, Capability::ConsolePending)
    }

    /// A `/api/v1/console` admin route. This is the default access level, so a
    /// route added without an explicit policy is never less protected than
    /// Console's default.
    pub(crate) fn console_admin(self, path: &str, route: MethodRouter<AppState>) -> Self {
        self.capability(path, route, Capability::ConsoleAdmin)
    }

    /// A bearer operator route under `/api/v1`.
    pub(crate) fn operator(self, path: &str, route: MethodRouter<AppState>) -> Self {
        self.capability(path, route, Capability::OperatorApi)
    }

    /// A sandbox route under `/api/v1/sandbox`.
    pub(crate) fn sandbox(
        self,
        path: &str,
        route: MethodRouter<AppState>,
        capability: Capability,
    ) -> Self {
        self.capability(path, route, capability)
    }

    /// Merges an already-built nested router and applies one capability to
    /// every route in it.
    pub(crate) fn merge_guarded(mut self, other: Router<AppState>, capability: Capability) -> Self {
        let guard = RouteGuard {
            state: self.state.clone(),
            policy: RoutePolicy::Any(capability),
        };
        self.router = self
            .router
            .merge(other.route_layer(middleware::from_fn_with_state(guard, authorize)));
        self
    }

    fn with_policy(
        mut self,
        path: &str,
        route: MethodRouter<AppState>,
        policy: RoutePolicy,
    ) -> Self {
        let guard = RouteGuard {
            state: self.state.clone(),
            policy,
        };
        let route = route.route_layer(middleware::from_fn_with_state(guard, authorize));
        self.router = self.router.route(path, route);
        self
    }

    pub(crate) fn into_router(self) -> Router<AppState> {
        self.router
    }
}

async fn authorize(State(guard): State<RouteGuard>, request: Request, next: Next) -> Response {
    let Some(required) = guard.policy.capability(request.method()) else {
        tracing::warn!(
            http_method = request.method().as_str(),
            http_route = matched_route(&request).as_str(),
            "authenticated caller denied because route has no authorization policy"
        );
        return ApiError::Forbidden("caller is not authorized for this route".to_owned())
            .into_response();
    };
    let surface = required.primary.surface();
    let has_authorization = authorization_present(request.headers());

    if has_authorization {
        return authorize_bearer(guard, request, next, required, surface).await;
    }

    if surface == Surface::Console
        && let Some(config) = guard.state.console_session().cloned()
        && let Some(session) = config.session_from_headers(request.headers())
    {
        return authorize_console_cookie(guard, request, next, required, &config, session).await;
    }

    record_outcome("unknown", "unauthorized");
    unauthenticated(surface)
}

/// Browsers never bring an `Authorization` header; everything here is a
/// machine credential. The sandbox token, a Console-issued JWT with its own
/// audience, is tried first.
async fn authorize_bearer(
    guard: RouteGuard,
    mut request: Request,
    next: Next,
    required: RequiredCapability,
    surface: Surface,
) -> Response {
    let sandbox_config = guard
        .state
        .console_session()
        .and_then(ConsoleSessionConfig::sandbox_jwt)
        .or_else(SandboxJwtConfig::from_env);
    match authenticate_sandbox(&guard.state, request.headers(), sandbox_config).await {
        Ok(SandboxAuthentication::Authenticated(caller)) => {
            return finish(request, next, required, *caller).await;
        }
        Ok(SandboxAuthentication::Invalid) => {
            record_outcome("principal", "unauthorized");
            return authorization_failure(surface, AuthorizationFailure::SandboxInvalid);
        }
        Ok(SandboxAuthentication::InvalidOrMissing) => {
            record_outcome("principal", "unauthorized");
            return authorization_failure(surface, AuthorizationFailure::SandboxInvalidOrMissing);
        }
        Ok(SandboxAuthentication::NotPresent) => {}
        Err(error) => return error.into_response(),
    }

    // A Console API key is an opaque token, so its lookup is independent of the
    // JWT checks.
    if let Some(pool) = guard.state.console_db_optional() {
        let token = bearer_token(request.headers()).unwrap_or_default();
        if !token.is_empty() {
            let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
            match find_console_api_key(&pool, &token_hash).await {
                Ok(Some((key_id, owner))) => {
                    if !owner.admin {
                        record_outcome("bearer", "forbidden");
                        return authorization_failure(
                            surface,
                            AuthorizationFailure::BearerNotAdmin,
                        );
                    }
                    let mut caller = AuthenticatedCaller::new(
                        CallerClass::ApiClient,
                        owner.email.clone(),
                        [Capability::OperatorApi],
                        None,
                        None,
                    );
                    caller.attach_bearer_api_key(key_id, owner);
                    return finish(request, next, required, caller).await;
                }
                Ok(None) => {}
                Err(error) => return ApiError::Internal(error.to_string()).into_response(),
            }
        }
    }

    // A session OAuth access token claims the session resource as its
    // audience; anything else falls through.
    match crate::mcp::authenticate_session_oauth(request.headers()) {
        Ok(Some(oauth)) => {
            return authorize_session_oauth(guard, request, next, required, oauth).await;
        }
        Ok(None) => {}
        Err(ApiError::Unauthorized(message)) => {
            record_outcome("user", "unauthorized");
            return ApiError::Unauthorized(message).into_response();
        }
        Err(error) => return error.into_response(),
    }

    // api-rs's static admin key and API client tokens.
    match guard.state.auth().authenticate(request.headers()) {
        Ok(mut caller) => {
            if caller.class() == CallerClass::ApiClient {
                let pool = match guard.state.console_db() {
                    Ok(pool) => pool,
                    Err(error) => return error.into_response(),
                };
                match crate::api_clients::refresh_api_client(&pool, &mut caller).await {
                    Ok(client) => {
                        request.extensions_mut().insert(client);
                    }
                    Err(error) => {
                        record_outcome(caller.class().as_str(), "unauthorized");
                        return error.into_response();
                    }
                }
            }
            finish(request, next, required, caller).await
        }
        Err(ApiError::Internal(message)) => ApiError::Internal(message).into_response(),
        Err(_) => {
            record_outcome("unknown", "unauthorized");
            authorization_failure(surface, AuthorizationFailure::SessionForbidden)
        }
    }
}

/// Admits a verified session OAuth token. The kill switch and the live grant
/// come first, then the cheap route and namespace checks, then the persisted
/// owner of an existing session. `finish` repeats the route checks.
async fn authorize_session_oauth(
    guard: RouteGuard,
    request: Request,
    next: Next,
    required: RequiredCapability,
    oauth: crate::mcp::SessionOAuth,
) -> Response {
    if !crate::mcp::session_oauth_enabled() {
        record_outcome("user", "unauthorized");
        return ApiError::Unauthorized("session OAuth is disabled".to_owned()).into_response();
    }
    let pool = match guard.state.console_db() {
        Ok(pool) => pool,
        Err(error) => return error.into_response(),
    };
    match session_oauth_grant_live(&pool, &oauth).await {
        Ok(true) => {}
        Ok(false) => {
            record_outcome("user", "unauthorized");
            return ApiError::Unauthorized(
                "the session grant was revoked or has expired".to_owned(),
            )
            .into_response();
        }
        Err(error) => return error.into_response(),
    }
    let caller = AuthenticatedCaller::for_session_oauth(oauth.clone());
    if !required.permits(&caller) {
        record_outcome("user", "forbidden");
        return capability_failure(&caller, required);
    }
    if let Err(response) = user_route_admitted(&request, &oauth) {
        return response;
    }
    let thread_key = crate::routes::session_thread_key_from_request(&request);
    if let Err(error) = user_owns_existing_session(&guard.state, thread_key, &oauth).await {
        record_outcome("user", "forbidden");
        return error.into_response();
    }
    finish(request, next, required, caller).await
}

/// Whether the token's grant still authorizes it, by the live Console rows.
pub(crate) async fn session_oauth_grant_live(
    pool: &sqlx::PgPool,
    oauth: &crate::mcp::SessionOAuth,
) -> Result<bool, ApiError> {
    centaur_console_db::areas::auth_pages::grant_is_live(
        pool,
        oauth.grant_id,
        oauth.user_id,
        oauth.client_id,
        oauth.principal_id,
    )
    .await
    .map_err(|error| ApiError::Internal(format!("failed to check the session grant: {error}")))
}

/// The session operations a user token may call. Everything else, including
/// sandbox drain, workflows, and Slack, is refused whatever the
/// token's scopes.
pub(crate) fn user_route_allowed(method: &Method, route: &str) -> bool {
    matches!(
        (method, route),
        (
            &Method::GET | &Method::HEAD,
            "/api/session/{thread_key}" | "/api/session/{thread_key}/events"
        ) | (
            &Method::POST,
            "/api/session/{thread_key}"
                | "/api/session/{thread_key}/messages"
                | "/api/session/{thread_key}/execute"
                | "/api/session/{thread_key}/interrupt"
                | "/api/session/{thread_key}/pause"
        ) | (&Method::DELETE, "/api/session/{thread_key}/sandbox")
    )
}

/// The route allowlist and the `user:<principal oid>:` namespace.
#[allow(clippy::result_large_err)]
fn user_route_admitted(
    request: &Request,
    oauth: &crate::mcp::SessionOAuth,
) -> Result<(), Response> {
    let route = matched_route(request);
    let thread_key = crate::routes::session_thread_key_from_request(request);
    if user_route_allowed(request.method(), &route)
        && thread_key.is_some_and(|key| oauth.owns_thread_key(key.as_str()))
    {
        return Ok(());
    }
    record_outcome("user", "forbidden");
    Err(ApiError::Forbidden("caller is not authorized for this session".to_owned()).into_response())
}

/// An existing session must be persisted as owned by exactly the token's
/// principal; one with no owner, or another, is refused. A missing session is
/// left to the handler: create makes it with the token's principal, and every
/// other route answers 404.
async fn user_owns_existing_session(
    state: &AppState,
    thread_key: Option<centaur_session_core::ThreadKey>,
    oauth: &crate::mcp::SessionOAuth,
) -> Result<(), ApiError> {
    let Some(thread_key) = thread_key else {
        return Err(ApiError::Forbidden(
            "caller is not authorized for this session".to_owned(),
        ));
    };
    match state.runtime()?.session(&thread_key).await {
        Ok(session)
            if session.iron_control_principal.as_deref() == Some(oauth.principal_oid.as_str()) =>
        {
            Ok(())
        }
        Ok(_) => Err(ApiError::Forbidden(
            "caller is not authorized for this session".to_owned(),
        )),
        Err(centaur_session_runtime::SessionRuntimeError::Store(
            centaur_session_sqlx::SessionStoreError::NotFound { .. },
        )) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn authorize_console_cookie(
    guard: RouteGuard,
    mut request: Request,
    next: Next,
    required: RequiredCapability,
    config: &ConsoleSessionConfig,
    session: ConsoleSession,
) -> Response {
    let Some(user_id) = session.user_id() else {
        record_outcome("console", "unauthorized");
        return authorization_failure(Surface::Console, AuthorizationFailure::NoCredential);
    };
    let pool = match guard.state.console_session_db() {
        Ok(pool) => pool,
        Err(error) => return error.into_response(),
    };
    let user = match find_console_user(&pool, user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            record_outcome("console", "unauthorized");
            return authorization_failure(Surface::Console, AuthorizationFailure::NoCredential);
        }
        Err(error) => return ApiError::Internal(error.to_string()).into_response(),
    };

    // The order is Console's: disabled, pending, Origin, admin.
    if user.status == ConsoleUserStatus::Disabled {
        record_outcome("console", "unauthorized");
        let mut response =
            authorization_failure(Surface::Console, AuthorizationFailure::AccountDisabled);
        let cleared = ConsoleSession::anonymous();
        if let Some(cookie) = config.session_cookie_header(&cleared) {
            response.headers_mut().append(SET_COOKIE, cookie);
        }
        return response;
    }
    let mut caller = AuthenticatedCaller::new(
        CallerClass::Console,
        user.email.clone(),
        console_capabilities(&user),
        None,
        None,
    );
    caller.attach_console_user(user.clone(), Some(session.clone()));
    if user.status == ConsoleUserStatus::Pending && user.admin {
        // A pending admin never receives admin access, matching the old guard.
        caller.retain_capabilities(|capability| capability != Capability::ConsoleAdmin);
    }

    // Console's order: pending before Origin, Origin before admin.
    if user.status == ConsoleUserStatus::Pending && !required.permits(&caller) {
        record_outcome("console", "forbidden");
        return authorization_failure(Surface::Console, AuthorizationFailure::AccountPending);
    }
    let is_safe_method = matches!(request.method(), &Method::GET | &Method::HEAD);
    if !is_safe_method && !origin_matches(request.headers(), config) {
        record_outcome("console", "forbidden");
        return authorization_failure(Surface::Console, AuthorizationFailure::Csrf);
    }
    if !required.permits(&caller) {
        record_outcome("console", "forbidden");
        return authorization_failure(Surface::Console, AuthorizationFailure::AdminRequired);
    }

    request.extensions_mut().insert(user);
    request.extensions_mut().insert(session);
    record_outcome("console", "authorized");
    next.run(request).await
}

/// The capabilities a Console user's session grants.
pub(crate) fn console_capabilities(user: &ConsoleUser) -> Vec<Capability> {
    match user.status {
        ConsoleUserStatus::Pending | ConsoleUserStatus::Disabled => {
            vec![Capability::ConsoleRead, Capability::ConsolePending]
        }
        ConsoleUserStatus::Active if user.admin => vec![
            Capability::ConsoleRead,
            Capability::ConsoleAdmin,
            Capability::ConsoleUser,
        ],
        ConsoleUserStatus::Active => vec![Capability::ConsoleRead, Capability::ConsoleUser],
    }
}

/// Runs the caller-specific restrictions that are not a route capability, then
/// enforces the route's capability.
async fn finish(
    mut request: Request,
    next: Next,
    required: RequiredCapability,
    caller: AuthenticatedCaller,
) -> Response {
    if !required.permits(&caller) {
        record_outcome(caller.class().as_str(), "forbidden");
        return capability_failure(&caller, required);
    }

    let route = matched_route(&request);
    let thread_key = crate::routes::session_thread_key_from_request(&request);

    if let Some(prefixes) = caller.platform_prefixes()
        && route.starts_with("/api/session/")
        && let Some(thread_key) = thread_key.clone()
        && !crate::routes::thread_key_matches_platform(prefixes, thread_key.as_str())
    {
        record_outcome(caller.class().as_str(), "forbidden");
        return ApiError::Forbidden("caller is not authorized for this session".to_owned())
            .into_response();
    }
    if caller.class() == CallerClass::ApiClient
        && let Some(client) = request
            .extensions()
            .get::<crate::api_clients::ApiClientContext>()
        && !crate::routes::api_client_may_touch(client, &route, thread_key.clone())
    {
        record_outcome("api_client", "forbidden");
        return ApiError::Forbidden("caller is not authorized for this session".to_owned())
            .into_response();
    }
    if caller.class() == CallerClass::User {
        // A user caller exists only with its verified token.
        let admitted = caller.session_oauth().is_some_and(|oauth| {
            user_route_allowed(request.method(), &route)
                && thread_key
                    .as_ref()
                    .is_some_and(|key| oauth.owns_thread_key(key.as_str()))
        });
        if !admitted {
            record_outcome("user", "forbidden");
            return ApiError::Forbidden("caller is not authorized for this session".to_owned())
                .into_response();
        }
        if let Some(oauth) = caller.session_oauth().cloned() {
            request.extensions_mut().insert(oauth);
        }
    }

    record_outcome(caller.class().as_str(), "authorized");
    if let Some(user) = caller.console_user().cloned() {
        request.extensions_mut().insert(user);
    }
    if let Some(session) = caller.console_session().cloned() {
        request.extensions_mut().insert(session);
    }
    if let Some(key_id) = caller.bearer_api_key() {
        let owner = caller.console_user().cloned().expect("bearer owner");
        request.extensions_mut().insert(BearerUser(owner));
        request.extensions_mut().insert(BearerApiKey(key_id));
    }
    if caller.is_sandbox_delegated() {
        request.extensions_mut().insert(SandboxDelegated);
    }
    if let Some(binding) = caller.sandbox().cloned() {
        request.extensions_mut().insert(SandboxContext {
            proxy: binding.proxy,
            claims: binding.claims,
        });
    }
    request.extensions_mut().insert(caller);
    next.run(request).await
}

fn capability_failure(caller: &AuthenticatedCaller, required: RequiredCapability) -> Response {
    match required.primary.surface() {
        Surface::Console => {
            // A caller without any Console capability (an API key that is not
            // an operator credential for this route, or a sandbox token that is
            // not delegated) keeps Console's rejection.
            match caller.console_user() {
                Some(user) if user.status == ConsoleUserStatus::Pending => {
                    authorization_failure(Surface::Console, AuthorizationFailure::AccountPending)
                }
                Some(user) if user.status == ConsoleUserStatus::Active && !user.admin => {
                    authorization_failure(Surface::Console, AuthorizationFailure::AdminRequired)
                }
                _ => {
                    authorization_failure(Surface::Console, AuthorizationFailure::SessionForbidden)
                }
            }
        }
        Surface::Bearer => {
            ApiError::Forbidden("caller is not authorized for this operator route".to_owned())
                .into_response()
        }
        Surface::Sandbox => ConsoleError::new(
            StatusCode::FORBIDDEN,
            "sandbox token is not authorized for this route",
        )
        .into_response(),
        Surface::ApiRs => ApiError::Forbidden("caller is not authorized for this route".to_owned())
            .into_response(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthorizationFailure {
    /// No credential at all, or one that did not verify.
    NoCredential,
    /// A sandbox JWT whose signature/claims do not verify.
    SandboxInvalidOrMissing,
    /// A sandbox JWT that verifies but whose live binding failed.
    SandboxInvalid,
    /// A Console API key owner who is not an admin.
    BearerNotAdmin,
    /// A Console cookie for a disabled account.
    AccountDisabled,
    /// A Console cookie for a pending account.
    AccountPending,
    /// An unsafe Console cookie request without the exact Origin.
    Csrf,
    /// A Console caller that does not hold the route's admin level.
    AdminRequired,
    /// An Authorization header that is not an accepted Console credential.
    SessionForbidden,
}

fn authorization_failure(surface: Surface, failure: AuthorizationFailure) -> Response {
    match surface {
        Surface::Console => console_failure(failure),
        Surface::Bearer => match failure {
            AuthorizationFailure::BearerNotAdmin => {
                ConsoleError::new(StatusCode::FORBIDDEN, "API key owner is not an admin")
                    .into_response()
            }
            _ => ConsoleError::new(StatusCode::UNAUTHORIZED, "invalid or missing API key")
                .into_response(),
        },
        Surface::Sandbox => match failure {
            AuthorizationFailure::SandboxInvalid => {
                ConsoleError::new(StatusCode::UNAUTHORIZED, "invalid sandbox token").into_response()
            }
            _ => ConsoleError::new(StatusCode::UNAUTHORIZED, "invalid or missing sandbox token")
                .into_response(),
        },
        Surface::ApiRs => match failure {
            AuthorizationFailure::BearerNotAdmin => {
                ApiError::Forbidden("API key owner is not an admin".to_owned()).into_response()
            }
            _ => ApiError::Unauthorized("missing bearer token".to_owned()).into_response(),
        },
    }
}

fn unauthenticated(surface: Surface) -> Response {
    match surface {
        Surface::ApiRs => ApiError::Unauthorized("missing bearer token".to_owned()).into_response(),
        Surface::Console => ConsoleError::new(StatusCode::UNAUTHORIZED, "console session required")
            .with_reason("session_required")
            .into_response(),
        Surface::Bearer => {
            ConsoleError::new(StatusCode::UNAUTHORIZED, "invalid or missing API key")
                .into_response()
        }
        Surface::Sandbox => {
            ConsoleError::new(StatusCode::UNAUTHORIZED, "invalid or missing sandbox token")
                .into_response()
        }
    }
}

fn console_failure(failure: AuthorizationFailure) -> Response {
    let (status, message, reason) = match failure {
        AuthorizationFailure::NoCredential => (
            StatusCode::UNAUTHORIZED,
            "console session required",
            "session_required",
        ),
        AuthorizationFailure::SandboxInvalidOrMissing | AuthorizationFailure::SandboxInvalid => (
            StatusCode::FORBIDDEN,
            "the console API requires a console session; API keys are not accepted \
             (the bearer API is /api/v1 outside /api/v1/console)",
            "session_required",
        ),
        AuthorizationFailure::SessionForbidden => (
            StatusCode::FORBIDDEN,
            "the console API requires a console session; API keys are not accepted \
             (the bearer API is /api/v1 outside /api/v1/console)",
            "session_required",
        ),
        AuthorizationFailure::BearerNotAdmin => (
            StatusCode::FORBIDDEN,
            "the console API requires a console session; API keys are not accepted \
             (the bearer API is /api/v1 outside /api/v1/console)",
            "session_required",
        ),
        AuthorizationFailure::AccountDisabled => (
            StatusCode::UNAUTHORIZED,
            "account disabled",
            "account_disabled",
        ),
        AuthorizationFailure::AccountPending => (
            StatusCode::FORBIDDEN,
            "account pending approval",
            "account_pending",
        ),
        AuthorizationFailure::Csrf => (
            StatusCode::FORBIDDEN,
            "invalid or missing CSRF token",
            "csrf",
        ),
        AuthorizationFailure::AdminRequired => (
            StatusCode::FORBIDDEN,
            "admin access required",
            "admin_required",
        ),
    };
    ConsoleError::new(status, message)
        .with_reason(reason)
        .into_response()
}

fn authorization_present(headers: &HeaderMap) -> bool {
    headers.get(AUTHORIZATION).is_some_and(|value| {
        value
            .to_str()
            .map_or(true, |value| !value.trim().is_empty())
    })
}

fn origin_matches(headers: &HeaderMap, config: &ConsoleSessionConfig) -> bool {
    request_origin(headers) == Some(config.public_origin())
}

fn matched_route<B>(request: &Request<B>) -> String {
    request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_else(|| "__unmatched__".to_owned())
}

fn record_outcome(class: &'static str, outcome: &'static str) {
    centaur_telemetry::record_api_authentication(class, outcome);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(status: ConsoleUserStatus, admin: bool) -> ConsoleUser {
        ConsoleUser {
            id: 42,
            email: "user@example.test".to_owned(),
            name: Some("User".to_owned()),
            admin,
            status,
        }
    }

    #[test]
    fn console_capabilities_follow_the_account_level() {
        let admin = console_capabilities(&user(ConsoleUserStatus::Active, true));
        assert!(admin.contains(&Capability::ConsoleAdmin));
        assert!(admin.contains(&Capability::ConsoleUser));
        assert!(admin.contains(&Capability::ConsoleRead));

        let active = console_capabilities(&user(ConsoleUserStatus::Active, false));
        assert!(!active.contains(&Capability::ConsoleAdmin));
        assert!(active.contains(&Capability::ConsoleUser));

        let pending = console_capabilities(&user(ConsoleUserStatus::Pending, false));
        assert!(!pending.contains(&Capability::ConsoleUser));
        assert!(pending.contains(&Capability::ConsolePending));
    }

    #[test]
    fn console_levels_imply_weaker_levels_but_not_the_reverse() {
        assert!(Capability::ConsoleAdmin.satisfies(Capability::ConsoleUser));
        assert!(Capability::ConsoleAdmin.satisfies(Capability::ConsolePending));
        assert!(Capability::ConsoleAdmin.satisfies(Capability::ConsoleRead));
        assert!(Capability::ConsoleUser.satisfies(Capability::ConsolePending));
        assert!(!Capability::ConsolePending.satisfies(Capability::ConsoleUser));
        assert!(!Capability::ConsoleUser.satisfies(Capability::ConsoleAdmin));
        assert!(Capability::ConsoleDelegate.satisfies(Capability::ConsoleAdmin));
        assert!(!Capability::OperatorApi.satisfies(Capability::ConsoleAdmin));
    }

    #[test]
    fn capability_names_round_trip_and_cover_the_catalog() {
        let catalog = [
            Capability::SessionsRead,
            Capability::SessionsWrite,
            Capability::SandboxesDrain,
            Capability::WorkflowsRead,
            Capability::WorkflowsWrite,
            Capability::WorkflowsEvents,
            Capability::WorkflowsActions,
            Capability::SlackProxy,
            Capability::SlackExternalTeamsRead,
            Capability::SlackExternalTeamsWrite,
            Capability::ConsoleRead,
            Capability::ConsolePending,
            Capability::ConsoleUser,
            Capability::ConsoleAdmin,
            Capability::OperatorApi,
            Capability::SandboxPermissions,
            Capability::SandboxSkills,
            Capability::SandboxTasks,
            Capability::SandboxOauthApps,
            Capability::SessionsSpawnPeer,
            Capability::SessionsStopPeer,
            Capability::SwarmBoard,
            Capability::ConsoleDelegate,
        ];
        for capability in catalog {
            assert_eq!(
                Capability::from_str(capability.as_str()),
                Some(capability),
                "{}",
                capability.as_str()
            );
        }
        assert_eq!(Capability::from_str("unknown"), None);
    }

    #[test]
    fn api_rs_service_credentials_do_not_gain_console_or_operator_access() {
        for capability in Capability::API_RS {
            assert!(!matches!(
                capability.surface(),
                Surface::Console | Surface::Bearer | Surface::Sandbox
            ));
        }
        assert!(!Capability::API_RS.contains(&Capability::OperatorApi));
        assert!(!Capability::API_RS.contains(&Capability::SlackProxy));
    }

    #[test]
    fn user_tokens_reach_only_the_session_operations_they_need() {
        for (method, route) in [
            (Method::GET, "/api/session/{thread_key}"),
            (Method::HEAD, "/api/session/{thread_key}"),
            (Method::GET, "/api/session/{thread_key}/events"),
            (Method::HEAD, "/api/session/{thread_key}/events"),
            (Method::POST, "/api/session/{thread_key}"),
            (Method::POST, "/api/session/{thread_key}/messages"),
            (Method::POST, "/api/session/{thread_key}/execute"),
            (Method::POST, "/api/session/{thread_key}/interrupt"),
            (Method::POST, "/api/session/{thread_key}/pause"),
            (Method::DELETE, "/api/session/{thread_key}/sandbox"),
        ] {
            assert!(user_route_allowed(&method, route), "{method} {route}");
        }
        for (method, route) in [
            (Method::DELETE, "/api/session/{thread_key}"),
            (Method::GET, "/api/session/{thread_key}/messages"),
            (Method::POST, "/api/session/{thread_key}/events"),
            (Method::POST, "/api/sandboxes/drain"),
            (Method::POST, "/api/workflows/runs"),
            (Method::GET, "/api/workflows/runs"),
            (Method::GET, "/api/slack/bots"),
            (Method::GET, "/api/v1/console/me"),
        ] {
            assert!(!user_route_allowed(&method, route), "{method} {route}");
        }
    }

    #[test]
    fn user_scopes_never_grant_drain_workflows_or_slack() {
        let oauth = crate::mcp::SessionOAuth {
            user_id: 1,
            user_oid: "usr_test".to_owned(),
            principal_id: 1,
            principal_oid: "prn_test".to_owned(),
            client_id: 1,
            client_oid: "moc_test".to_owned(),
            grant_id: 1,
            grant_oid: "mog_test".to_owned(),
            scopes: vec!["sessions:read".to_owned(), "sessions:write".to_owned()],
            expires_at: 0,
        };
        let caller = AuthenticatedCaller::for_session_oauth(oauth.clone());
        assert_eq!(caller.class(), CallerClass::User);
        assert_eq!(caller.class().as_str(), "user");
        assert_eq!(caller.principal_subject(), Some("prn_test"));
        for granted in [
            Capability::SessionsRead,
            Capability::SessionsWrite,
            Capability::SessionsSandboxRelease,
        ] {
            assert!(caller.has_capability(granted));
        }
        for refused in [
            Capability::SandboxesDrain,
            Capability::WorkflowsRead,
            Capability::WorkflowsWrite,
            Capability::WorkflowsEvents,
            Capability::WorkflowsActions,
            Capability::SlackProxy,
            Capability::SlackBotsRead,
            Capability::SlackExternalTeamsRead,
            Capability::ConsoleUser,
            Capability::OperatorApi,
        ] {
            assert!(!caller.has_capability(refused), "{}", refused.as_str());
        }
        let reader = AuthenticatedCaller::for_session_oauth(crate::mcp::SessionOAuth {
            scopes: vec!["sessions:read".to_owned()],
            ..oauth.clone()
        });
        assert!(reader.has_capability(Capability::SessionsRead));
        assert!(!reader.has_capability(Capability::SessionsWrite));
        assert!(!reader.has_capability(Capability::SessionsSandboxRelease));

        let pause = RoutePolicy::Either(
            Capability::SessionsSandboxRelease,
            Capability::SandboxesDrain,
        )
        .capability(&Method::POST)
        .unwrap();
        assert!(pause.permits(&caller));
        assert!(!pause.permits(&reader));

        assert!(oauth.owns_thread_key("user:prn_test:thread-1"));
        assert!(!oauth.owns_thread_key("user:prn_test:"));
        assert!(!oauth.owns_thread_key("user:prn_test_other:thread-1"));
        assert!(!oauth.owns_thread_key("user:prn_other:thread-1"));
        assert!(!oauth.owns_thread_key("api:prn_test:thread-1"));
        assert!(!oauth.owns_thread_key("slack:C1:1.2"));
    }

    #[test]
    fn surfaces_follow_the_required_capability() {
        assert_eq!(Capability::ConsoleAdmin.surface(), Surface::Console);
        assert_eq!(Capability::OperatorApi.surface(), Surface::Bearer);
        assert_eq!(Capability::SandboxSkills.surface(), Surface::Sandbox);
        assert_eq!(Capability::SessionsRead.surface(), Surface::ApiRs);
    }
}
