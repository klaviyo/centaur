//! MCP OAuth authorization server: metadata, dynamic client registration, the
//! server-rendered consent page, the token endpoint, and RFC 7009 revocation.
//!
//! Two kinds of grant share these endpoints:
//! - `mcp:tools` for the `/mcp` resource, from public clients that registered
//!   themselves (RFC 7591). Unchanged behavior.
//! - Session OAuth: `sessions:read`/`sessions:write` for the api-rs session
//!   resource ([`session_resource_url`]), only from admin-registered
//!   confidential clients authenticating with `client_secret_basic`, only
//!   while `CENTAUR_SESSION_OAUTH_ENABLED` is on, only from an SSO-signed-in
//!   Console session (unless `CENTAUR_SESSION_OAUTH_REQUIRE_SSO=false`), and,
//!   for `sessions:write`, only after the user ticks a high-privilege
//!   acknowledgement. Session grants rotate refresh tokens with replay
//!   detection, idle out after 14 days, end after 30, and mint 15-minute
//!   access tokens that carry the grant id (`gid`) api-rs re-checks live.
//!
//! Responses keep the Console endpoint's wire contract: identical metadata,
//! redirect errors, consent form fields, JSON error messages, and
//! `Cache-Control: no-store` on every token response.
//!
//! Requests are typed per endpoint instead of a merged params hash:
//! registration takes the RFC 7591 JSON body, the token endpoint takes the
//! RFC 6749 form body, and the consent page takes typed query/form fields.

use axum::{
    extract::{OriginalUri, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use centaur_console_db::{
    ConsoleUser, ConsoleUserStatus,
    areas::auth_pages::{
        CodeExchange, CodeExchangeOutcome, DEFAULT_GRANT_TYPES, DEFAULT_RESPONSE_TYPES,
        DEFAULT_SCOPES, McpClient, NewMcpClient, REFRESH_TOKEN_TTL_SECONDS, RevokeReason,
        RotateOutcome, SESSION_SCOPES, SUPPORTED_SCOPES, allowed_redirect_uri,
        create_authorization_code, create_mcp_client, exchange_authorization_code as exchange_code,
        find_grant, find_mcp_client, find_refresh_token_by_hash, find_usable_authorization_code,
        is_session_scope, principal_foreign_id, provision_user_principal, requests_session_scope,
        revoke_grant, revoke_refresh_tokens_for_user, rotate_refresh_token,
        session_access_token_ttl_seconds, session_grant_max_seconds, session_refresh_idle_seconds,
        strict_https_redirect_uri, touch_mcp_client_last_used,
    },
    find_console_user,
    model::{self, ConsoleModel},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use super::{absolute_url, console_config, console_env, public_base_url, require_active_user};
use crate::{
    AppState,
    console::{
        assets,
        http::{ConsoleError, request_origin},
        pages::{
            SERVER_PAGE_CSP, escape_html, html_response as html_page, redirect,
            server_page_csp as server_page,
        },
        request::{ConsoleBody, ConsoleForm, ConsoleQuery},
    },
    console_session::ConsoleSessionConfig,
    grant_revocation::end_grant_executions,
    mcp::{
        session_oauth_enabled, session_oauth_require_sso, session_resource_url,
        verify_console_user_jwt,
    },
};

const ACCESS_TOKEN_TTL_SECONDS: i64 = 60 * 60;
/// The client authentication methods the token and revocation endpoints take.
const CLIENT_AUTH_METHODS: [&str; 2] = ["none", "client_secret_basic"];

/// `POST /mcp/oauth/register`: RFC 7591 client metadata as a JSON body.
///
/// The lists are normalized and validated hand-written because this endpoint
/// answers the OAuth `invalid_client_metadata` error, not a field envelope.
#[derive(Debug, Deserialize)]
pub(super) struct RegisterRequest {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    client_uri: Option<String>,
    #[serde(default)]
    logo_uri: Option<String>,
    #[serde(default)]
    contacts: Option<Vec<String>>,
    #[serde(default)]
    software_id: Option<String>,
    #[serde(default)]
    software_version: Option<String>,
}

fn validate_registration(
    redirect_uris: &[String],
    grant_types: &[String],
    response_types: &[String],
    scopes: &[String],
) -> Result<(), String> {
    if redirect_uris.is_empty() {
        return Err("redirect_uris can't be blank".to_owned());
    }
    if let Some(uri) = redirect_uris.iter().find(|uri| !allowed_redirect_uri(uri)) {
        return Err(format!("redirect_uris contains an invalid URI: {uri}"));
    }
    if let Some(value) = grant_types
        .iter()
        .find(|value| !DEFAULT_GRANT_TYPES.contains(&value.as_str()))
    {
        return Err(format!(
            "grant_types must be one of {}: {value}",
            DEFAULT_GRANT_TYPES.join(", ")
        ));
    }
    if let Some(value) = response_types
        .iter()
        .find(|value| !DEFAULT_RESPONSE_TYPES.contains(&value.as_str()))
    {
        return Err(format!(
            "response_types must be one of {}: {value}",
            DEFAULT_RESPONSE_TYPES.join(", ")
        ));
    }
    if let Some(value) = scopes
        .iter()
        .find(|value| !DEFAULT_SCOPES.contains(&value.as_str()))
    {
        return Err(format!(
            "scope must be one of {}: {value}",
            DEFAULT_SCOPES.join(", ")
        ));
    }
    Ok(())
}

/// The authorization request: the consent page's query string and the consent
/// form share these flat field names. `decision` is the consent form's addition.
#[derive(Debug, Deserialize)]
pub(super) struct AuthorizationParams {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    decision: Option<String>,
    /// The consent form's high-privilege checkbox: `yes` when ticked.
    #[serde(default)]
    acknowledge_high_privilege: Option<String>,
}

/// `POST /mcp/oauth/token`: RFC 6749 token request, either grant type. A
/// confidential client authenticates with HTTP Basic or, alternatively, a form
/// `client_secret`; a public client sends only `client_id`.
#[derive(Debug, Deserialize)]
pub(super) struct TokenRequest {
    #[serde(default)]
    grant_type: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

/// `POST /mcp/oauth/revoke`: RFC 7009. The client authenticates as at the
/// token endpoint.
#[derive(Debug, Deserialize)]
pub(super) struct RevokeRequest {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    token_type_hint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

/// GET /.well-known/oauth-authorization-server and openid-configuration.
pub(super) async fn metadata(State(state): State<AppState>, _headers: HeaderMap) -> Response {
    let base = public_base_url(console_config(&state));
    server_page(
        axum::Json(MetadataPayload {
            authorization_endpoint: absolute_url(&base, "/mcp/oauth/authorize"),
            token_endpoint: absolute_url(&base, "/mcp/oauth/token"),
            registration_endpoint: absolute_url(&base, "/mcp/oauth/register"),
            revocation_endpoint: absolute_url(&base, "/mcp/oauth/revoke"),
            issuer: base,
            response_types_supported: DEFAULT_RESPONSE_TYPES,
            grant_types_supported: DEFAULT_GRANT_TYPES,
            code_challenge_methods_supported: ["S256"],
            token_endpoint_auth_methods_supported: CLIENT_AUTH_METHODS,
            revocation_endpoint_auth_methods_supported: CLIENT_AUTH_METHODS,
            // Session scopes are not advertised: only admin-registered clients
            // can use them, and those learn them from their registration.
            scopes_supported: DEFAULT_SCOPES,
            resource_parameter_supported: true,
        })
        .into_response(),
    )
}

/// The authorization-server metadata document.
#[derive(serde::Serialize)]
struct MetadataPayload {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    revocation_endpoint: String,
    response_types_supported: [&'static str; 1],
    grant_types_supported: [&'static str; 2],
    code_challenge_methods_supported: [&'static str; 1],
    token_endpoint_auth_methods_supported: [&'static str; 2],
    revocation_endpoint_auth_methods_supported: [&'static str; 2],
    scopes_supported: [&'static str; 1],
    resource_parameter_supported: bool,
}

/// POST /mcp/oauth/register
pub(super) async fn register(
    State(state): State<AppState>,
    ConsoleBody(request): ConsoleBody<RegisterRequest>,
) -> Response {
    let _config = console_config(&state);

    let redirect_uris = normalize_list(request.redirect_uris.clone(), &[]);
    let grant_types = normalize_list(request.grant_types.clone(), &DEFAULT_GRANT_TYPES);
    let response_types = normalize_list(request.response_types.clone(), &DEFAULT_RESPONSE_TYPES);
    let scopes = normalize_scope_param(request.scope.clone(), &DEFAULT_SCOPES);
    if let Err(message) =
        validate_registration(&redirect_uris, &grant_types, &response_types, &scopes)
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", &message);
    }
    let name = request
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("MCP client")
        .to_owned();
    let metadata = registration_metadata(&request);
    let client = NewMcpClient {
        name,
        redirect_uris,
        grant_types,
        response_types,
        scopes,
        metadata,
    };

    let pool = match state.console_session_db() {
        Ok(pool) => pool,
        Err(error) => return error.into_response(),
    };
    let client = match create_mcp_client(&pool, &client).await {
        Ok(client) => client,
        Err(error) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                &error.to_string(),
            );
        }
    };
    let body = ClientPayload {
        client_id: client.public_client_id(),
        client_name: client.name,
        redirect_uris: client.redirect_uris,
        grant_types: client.grant_types,
        response_types: client.response_types,
        scope: client.scopes.join(" "),
        token_endpoint_auth_method: "none",
    };
    server_page((StatusCode::CREATED, axum::Json(body)).into_response())
}

/// The created client.
#[derive(serde::Serialize)]
struct ClientPayload {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    scope: String,
    token_endpoint_auth_method: &'static str,
}

/// The registration metadata kept from the request parameters. An absent
/// or `null` field is dropped; any other value is stored as sent.
fn registration_metadata(request: &RegisterRequest) -> Value {
    let mut metadata = serde_json::Map::new();
    if let Some(value) = &request.client_uri {
        metadata.insert("client_uri".to_owned(), Value::String(value.clone()));
    }
    if let Some(value) = &request.logo_uri {
        metadata.insert("logo_uri".to_owned(), Value::String(value.clone()));
    }
    if let Some(value) = &request.contacts {
        metadata.insert(
            "contacts".to_owned(),
            serde_json::to_value(value).unwrap_or_default(),
        );
    }
    if let Some(value) = &request.software_id {
        metadata.insert("software_id".to_owned(), Value::String(value.clone()));
    }
    if let Some(value) = &request.software_version {
        metadata.insert("software_version".to_owned(), Value::String(value.clone()));
    }
    Value::Object(metadata)
}

/// GET /mcp/oauth/authorize
pub(super) async fn authorize_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConsoleQuery(params): ConsoleQuery<AuthorizationParams>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let config = console_config(&state).clone();
    let full_path = match uri.query() {
        Some(query) if !query.is_empty() => format!("{}?{query}", uri.path()),
        _ => uri.path().to_owned(),
    };
    let user =
        match require_active_user(&state, &config, &headers, Some(&full_path), SERVER_PAGE_CSP)
            .await
        {
            Ok(user) => user,
            Err(response) => return response,
        };
    let pool = match state.console_session_db() {
        Ok(pool) => pool,
        Err(error) => return error.into_response(),
    };
    let authorization = match validate_authorization(&pool, &params).await {
        Ok(authorization) => authorization,
        Err(response) => return response,
    };
    if let Err(response) = require_sso_for_session_scopes(&config, &headers, &authorization) {
        return response;
    }
    let form_fields = authorization.hidden_fields();
    let html = consent_html(&ConsentView {
        client_name: &authorization.client.name,
        redirect_host: &redirect_host(&authorization.redirect_uri),
        resource: &authorization.resource,
        scopes: &authorization.scopes,
        email: &user.email,
        admin_registered: authorization.client.is_admin_registered(),
        form_fields: &form_fields,
    });
    html_page(StatusCode::OK, html)
}

/// POST /mcp/oauth/authorize
pub(super) async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConsoleForm(params): ConsoleForm<AuthorizationParams>,
) -> Response {
    let config = console_config(&state).clone();
    if config.session_from_headers(&headers).is_none() {
        return csrf_rejection();
    }
    if !origin_valid(&headers, &config) {
        return csrf_rejection();
    }
    let user = match require_active_user(&state, &config, &headers, None, SERVER_PAGE_CSP).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    let pool = match state.console_session_db() {
        Ok(pool) => pool,
        Err(error) => return error.into_response(),
    };
    let authorization = match validate_authorization(&pool, &params).await {
        Ok(authorization) => authorization,
        Err(response) => return response,
    };
    if let Err(response) = require_sso_for_session_scopes(&config, &headers, &authorization) {
        return response;
    }
    if params.decision.as_deref() != Some("approve") {
        return authorization_redirect(
            &authorization.client,
            &authorization.redirect_uri,
            params.state.as_deref(),
            "access_denied",
            "The user denied the authorization request.",
        );
    }
    if authorization.high_privilege() && params.acknowledge_high_privilege.as_deref() != Some("yes")
    {
        return acknowledgement_required();
    }

    let principal = match provision_user_principal(&pool, &user).await {
        Ok(principal) => principal,
        Err(error) => {
            return oauth_error(StatusCode::BAD_REQUEST, "server_error", &error.to_string());
        }
    };
    let code = match create_authorization_code(
        &pool,
        authorization.client.id,
        user.id,
        principal.id,
        &authorization.redirect_uri,
        &authorization.code_challenge,
        &authorization.resource,
        &authorization.scopes,
    )
    .await
    {
        Ok(code) => code,
        Err(error) => {
            return oauth_error(StatusCode::BAD_REQUEST, "server_error", &error.to_string());
        }
    };
    if let Err(error) = touch_mcp_client_last_used(&pool, authorization.client.id).await {
        return ConsoleError::internal(error).into_response();
    }
    if authorization.session {
        tracing::info!(
            client_id = %authorization.client.public_client_id(),
            user_id = %model::User::oid(user.id),
            scope = %authorization.scopes.join(" "),
            "session OAuth consent granted"
        );
    }
    success_redirect(&authorization.redirect_uri, params.state.as_deref(), &code)
}

/// Session scopes need a Console session that signed in through SSO, so a
/// password (or pre-`amr`) session cannot delegate them.
#[allow(clippy::result_large_err)]
fn require_sso_for_session_scopes(
    config: &ConsoleSessionConfig,
    headers: &HeaderMap,
    authorization: &Authorization,
) -> Result<(), Response> {
    if !authorization.session || !session_oauth_require_sso() {
        return Ok(());
    }
    let signed_in_with_sso = config
        .session_from_headers(headers)
        .is_some_and(|session| session.signed_in_with_sso());
    if signed_in_with_sso {
        return Ok(());
    }
    Err(crate::console::pages::server_error_page(
        StatusCode::FORBIDDEN,
        "Single sign-on required",
        "Connecting an app to your sessions requires signing in with single sign-on. \
         Sign out, sign back in with your SSO provider, and try again.",
        Some("/logout"),
    ))
}

fn acknowledgement_required() -> Response {
    crate::console::pages::server_error_page(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Confirmation required",
        "This app asks for full control of your sessions. Go back, read the warning, \
         and tick the confirmation box to allow it.",
        None,
    )
}

/// POST /mcp/oauth/token
pub(super) async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConsoleForm(request): ConsoleForm<TokenRequest>,
) -> Response {
    let _config = console_config(&state);
    let response = match request.grant_type.as_deref() {
        Some("authorization_code") => exchange_authorization_code(&state, &headers, &request).await,
        Some("refresh_token") => exchange_refresh_token(&state, &headers, &request).await,
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Unsupported grant_type.",
        ),
    };
    no_store(response)
}

/// The client credentials a token or revocation request presented.
#[derive(Debug, Default, PartialEq, Eq)]
struct PresentedClient {
    client_id: String,
    secret: Option<String>,
}

/// Reads the client's credentials from HTTP Basic or the form, never both. A
/// Basic header must carry `client_id:client_secret`, each form-encoded first
/// (RFC 6749 section 2.3.1); a form `client_id` alongside Basic must match it.
#[allow(clippy::result_large_err)]
fn presented_client(
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_secret: Option<&str>,
) -> Result<PresentedClient, Response> {
    let basic = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
        .map(|(_, encoded)| encoded.trim());
    let form_secret = form_secret.filter(|secret| !secret.is_empty());
    let form_client_id = form_client_id
        .map(str::trim)
        .filter(|client_id| !client_id.is_empty());
    let Some(encoded) = basic else {
        return Ok(PresentedClient {
            client_id: form_client_id.unwrap_or_default().to_owned(),
            secret: form_secret.map(str::to_owned),
        });
    };
    if form_secret.is_some() {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Use one client authentication method.",
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|decoded| String::from_utf8(decoded).ok())
        .ok_or_else(invalid_client)?;
    let (id, secret) = decoded.split_once(':').ok_or_else(invalid_client)?;
    let decode = |value: &str| {
        urlencoding::decode(&value.replace('+', " "))
            .map(|value| value.into_owned())
            .map_err(|_| invalid_client())
    };
    let (id, secret) = (decode(id)?, decode(secret)?);
    if form_client_id.is_some_and(|form_id| form_id != id) {
        return Err(invalid_client());
    }
    Ok(PresentedClient {
        client_id: id,
        secret: Some(secret),
    })
}

/// Authenticates the client of a token or revocation request. A confidential
/// client must present its secret; a public client must not present one. An
/// unknown or disabled client, or a wrong secret, is `401 invalid_client`.
#[allow(clippy::result_large_err)]
async fn authenticate_client(
    pool: &sqlx::PgPool,
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_secret: Option<&str>,
) -> Result<McpClient, Response> {
    let presented = presented_client(headers, form_client_id, form_secret)?;
    let client = match find_mcp_client(pool, &presented.client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return Err(invalid_client()),
        Err(error) => return Err(ConsoleError::internal(error).into_response()),
    };
    if client.is_disabled() {
        return Err(invalid_client());
    }
    let authenticated = match (client.is_confidential(), presented.secret.as_deref()) {
        (true, Some(secret)) => client.verify_secret(secret),
        (true, None) => false,
        (false, None) => true,
        (false, Some(_)) => false,
    };
    if !authenticated {
        tracing::info!(
            client_id = %client.public_client_id(),
            "OAuth client authentication failed"
        );
        return Err(invalid_client());
    }
    Ok(client)
}

/// `401 invalid_client` with the Basic challenge RFC 6749 section 5.2 requires
/// when a client may authenticate through the `Authorization` header.
fn invalid_client() -> Response {
    let mut response = oauth_error(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "Client authentication failed.",
    );
    response.headers_mut().insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Basic realm="centaur-console", charset="UTF-8""#),
    );
    response
}

#[allow(clippy::result_large_err)]
async fn active_grant_user(
    pool: &sqlx::PgPool,
    user_id: i64,
    invalid: &str,
) -> Result<ConsoleUser, Response> {
    match find_console_user(pool, user_id).await {
        Ok(Some(user)) => Ok(user),
        Ok(None) => Err(invalid_grant(invalid)),
        Err(error) => Err(ConsoleError::internal(error).into_response()),
    }
}

/// The lifetimes one kind of grant uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GrantLifetimes {
    /// The grant's absolute cap; `None` is uncapped.
    grant_max: Option<i64>,
    refresh_ttl: i64,
    access_ttl: i64,
}

impl GrantLifetimes {
    /// A session grant's lifetimes come from the `CENTAUR_SESSION_OAUTH_*`
    /// settings alone; only an `mcp:tools` grant reads
    /// `CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS`, whose invalid value is this
    /// endpoint's own 400 in the RFC 6749 error body, not a silent
    /// prefix/fallback. It is checked before a grant can consume a code.
    #[allow(clippy::result_large_err)]
    fn for_resource(session: bool) -> Result<Self, Response> {
        if session {
            return Ok(Self {
                grant_max: Some(session_grant_max_seconds()),
                refresh_ttl: session_refresh_idle_seconds(),
                access_ttl: session_access_token_ttl_seconds(),
            });
        }
        let access_ttl = access_token_ttl_seconds()
            .map_err(|message| oauth_error(StatusCode::BAD_REQUEST, "invalid_request", &message))?;
        Ok(Self {
            grant_max: None,
            refresh_ttl: REFRESH_TOKEN_TTL_SECONDS,
            access_ttl,
        })
    }
}

/// Whether a code or refresh token is for the session resource.
fn is_session_grant(resource: &str, scopes: &[String]) -> bool {
    requests_session_scope(scopes) || session_resource_url().as_deref() == Some(resource)
}

/// A session grant is refused while the kill switch is off or once its client
/// may no longer hold session scopes.
fn session_grant_refusal(client: &McpClient) -> Option<Response> {
    if !session_oauth_enabled() {
        return Some(invalid_grant("Session OAuth is disabled."));
    }
    if !client.may_hold_session_scopes() {
        return Some(oauth_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "This client may not hold session scopes.",
        ));
    }
    None
}

async fn exchange_authorization_code(
    state: &AppState,
    headers: &HeaderMap,
    request: &TokenRequest,
) -> Response {
    let pool = match state.console_session_db() {
        Ok(pool) => pool,
        Err(error) => return error.into_response(),
    };
    let client = match authenticate_client(
        &pool,
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
    )
    .await
    {
        Ok(client) => client,
        Err(response) => return response,
    };
    let code_value = request.code.clone().unwrap_or_default();
    let code = match find_usable_authorization_code(&pool, &code_value).await {
        Ok(Some(code)) => code,
        Ok(None) => return invalid_grant("Authorization code is invalid or expired."),
        Err(error) => return ConsoleError::internal(error).into_response(),
    };
    if code.client_id != client.id {
        return invalid_grant("Authorization code was not issued to this client.");
    }
    if code.redirect_uri != request.redirect_uri.clone().unwrap_or_default() {
        return invalid_grant("redirect_uri does not match the authorization request.");
    }
    if !pkce_valid(
        &code.code_challenge,
        &request.code_verifier.clone().unwrap_or_default(),
    ) {
        return invalid_grant("PKCE verification failed.");
    }
    let session = is_session_grant(&code.resource, &code.scopes);
    if session && let Some(refusal) = session_grant_refusal(&client) {
        return refusal;
    }
    let lifetimes = match GrantLifetimes::for_resource(session) {
        Ok(lifetimes) => lifetimes,
        Err(response) => return response,
    };
    let user = match active_grant_user(
        &pool,
        code.user_id,
        "Authorization code is invalid or expired.",
    )
    .await
    {
        Ok(user) => user,
        Err(response) => return response,
    };
    // The code is consumed, the client's current terms and the user's status
    // re-checked under row locks, and the grant created, all in one
    // transaction.
    let exchanged = exchange_code(
        &pool,
        &CodeExchange {
            code_id: code.id,
            client_id: client.id,
            max_lifetime_seconds: lifetimes.grant_max,
            refresh_ttl_seconds: lifetimes.refresh_ttl,
        },
    )
    .await;
    let (grant_id, refresh, grant_expires_at) = match exchanged {
        Ok(CodeExchangeOutcome::Issued {
            grant_id,
            refresh_token,
            grant_expires_at,
        }) => (grant_id, refresh_token, grant_expires_at),
        Ok(CodeExchangeOutcome::CodeUnusable) => {
            return invalid_grant("Authorization code is invalid or expired.");
        }
        Ok(CodeExchangeOutcome::ClientChanged) => {
            return invalid_grant("The client's registration changed since this code was issued.");
        }
        Ok(CodeExchangeOutcome::UserInactive) => {
            return invalid_grant("User account is not active.");
        }
        Err(error) => return ConsoleError::internal(error).into_response(),
    };
    if let Err(error) = touch_mcp_client_last_used(&pool, client.id).await {
        return ConsoleError::internal(error).into_response();
    }
    render_token_response(
        &pool,
        Grant {
            id: grant_id,
            client: &client,
            user: &user,
            principal_id: code.principal_id,
            resource: &code.resource,
            scopes: &code.scopes,
            refresh_token: &refresh,
            access_ttl: lifetimes.access_ttl,
            expires_at: grant_expires_at,
        },
        console_config(state),
    )
    .await
}

async fn exchange_refresh_token(
    state: &AppState,
    headers: &HeaderMap,
    request: &TokenRequest,
) -> Response {
    let pool = match state.console_session_db() {
        Ok(pool) => pool,
        Err(error) => return error.into_response(),
    };
    let client = match authenticate_client(
        &pool,
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
    )
    .await
    {
        Ok(client) => client,
        Err(response) => return response,
    };
    let refresh_value = request.refresh_token.clone().unwrap_or_default();
    let refresh = match find_refresh_token_by_hash(&pool, &refresh_value).await {
        Ok(Some(refresh)) => refresh,
        Ok(None) => return invalid_grant("Refresh token is invalid or expired."),
        Err(error) => return ConsoleError::internal(error).into_response(),
    };
    if refresh.client_id != client.id {
        return invalid_grant("Refresh token was not issued to this client.");
    }
    let session = is_session_grant(&refresh.resource, &refresh.scopes);
    if session && let Some(refusal) = session_grant_refusal(&client) {
        return refusal;
    }
    let lifetimes = match GrantLifetimes::for_resource(session) {
        Ok(lifetimes) => lifetimes,
        Err(response) => return response,
    };
    let user = match active_grant_user(
        &pool,
        refresh.user_id,
        "Refresh token is invalid or expired.",
    )
    .await
    {
        Ok(user) => user,
        Err(response) => return response,
    };
    if user.status != ConsoleUserStatus::Active {
        match revoke_refresh_tokens_for_user(&pool, user.id).await {
            Ok(revoked) => end_grant_executions(state, &revoked).await,
            Err(error) => return ConsoleError::internal(error).into_response(),
        }
        return invalid_grant("User account is not active.");
    }
    let rotated = match rotate_refresh_token(&pool, refresh.id, lifetimes.refresh_ttl).await {
        Ok(RotateOutcome::Rotated { refresh_token }) => refresh_token,
        Ok(RotateOutcome::Replayed { grant_id }) => {
            // A rotated token came back: either the client retried or someone
            // else holds a copy. The whole family is revoked either way, and
            // so are the turns it started.
            tracing::warn!(
                grant_id = %model::McpOauthGrant::oid(grant_id),
                client_id = %client.public_client_id(),
                user_id = %model::User::oid(refresh.user_id),
                "refresh token replay detected; revoked the grant"
            );
            end_grant_executions(state, &[grant_id]).await;
            return invalid_grant("Refresh token is invalid or expired.");
        }
        Ok(RotateOutcome::Invalid) => return invalid_grant("Refresh token is invalid or expired."),
        Err(error) => return ConsoleError::internal(error).into_response(),
    };
    if let Err(error) = touch_mcp_client_last_used(&pool, client.id).await {
        return ConsoleError::internal(error).into_response();
    }
    render_token_response(
        &pool,
        Grant {
            id: refresh.grant_id,
            client: &client,
            user: &user,
            principal_id: refresh.principal_id,
            resource: &refresh.resource,
            scopes: &refresh.scopes,
            refresh_token: &rotated,
            access_ttl: lifetimes.access_ttl,
            expires_at: refresh.grant_expires_at,
        },
        console_config(state),
    )
    .await
}

/// An access token's `exp`, `now + ttl`, never past its grant's absolute cap
/// `grant_expires_at` (Unix seconds). `None` when the cap has already passed,
/// so no token can be signed at all.
fn access_token_exp(now: i64, ttl: i64, grant_expires_at: Option<i64>) -> Option<i64> {
    let exp = now.saturating_add(ttl);
    match grant_expires_at {
        Some(cap) if cap <= now => None,
        Some(cap) => Some(exp.min(cap)),
        None => Some(exp),
    }
}

/// POST /mcp/oauth/revoke (RFC 7009).
///
/// Revokes the grant behind a refresh token or a Console access token (by its
/// `gid` claim), when that grant belongs to the authenticated client. Every
/// outcome other than failed client authentication or a missing `token` is
/// `200 {}`, so the endpoint does not reveal whether a token existed.
pub(super) async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConsoleForm(request): ConsoleForm<RevokeRequest>,
) -> Response {
    let pool = match state.console_session_db() {
        Ok(pool) => pool,
        Err(error) => return no_store(error.into_response()),
    };
    let client = match authenticate_client(
        &pool,
        &headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
    )
    .await
    {
        Ok(client) => client,
        Err(response) => return no_store(response),
    };
    let Some(token) = request.token.as_deref().filter(|token| !token.is_empty()) else {
        return no_store(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token is required.",
        ));
    };
    let grant_id = match grant_named_by(&pool, token, request.token_type_hint.as_deref()).await {
        Ok(grant_id) => grant_id,
        Err(error) => return no_store(ConsoleError::internal(error).into_response()),
    };
    if let Some((grant_id, grant_client_id)) = grant_id {
        if grant_client_id == client.id {
            match revoke_grant(&pool, grant_id, RevokeReason::Client, None).await {
                Ok(true) => {
                    tracing::info!(
                        grant_id = %model::McpOauthGrant::oid(grant_id),
                        client_id = %client.public_client_id(),
                        "OAuth grant revoked by its client"
                    );
                    end_grant_executions(&state, &[grant_id]).await;
                }
                Ok(false) => {}
                Err(error) => return no_store(ConsoleError::internal(error).into_response()),
            }
        } else {
            tracing::info!(
                client_id = %client.public_client_id(),
                "client tried to revoke another client's token; ignored"
            );
        }
    }
    no_store(server_page(
        axum::Json(serde_json::json!({})).into_response(),
    ))
}

/// The `(grant id, client id)` a revocation request's token names: a refresh
/// token by its digest, or a verified Console access token by its `gid`. The
/// hint only orders the lookups.
async fn grant_named_by(
    pool: &sqlx::PgPool,
    token: &str,
    hint: Option<&str>,
) -> Result<Option<(i64, i64)>, centaur_console_db::Error> {
    let looks_like_jwt = token.matches('.').count() == 2;
    let access_first = hint == Some("access_token") || (hint.is_none() && looks_like_jwt);
    let by_access_token = || async {
        if !looks_like_jwt {
            return Ok(None);
        }
        let Ok(Some(claims)) = verify_console_user_jwt(token) else {
            return Ok(None);
        };
        let (Some(grant_id), Some(client_id)) = (claims.grant_id(), claims.client_id()) else {
            return Ok(None);
        };
        Ok(find_grant(pool, grant_id)
            .await?
            .filter(|grant| grant.client_id == client_id)
            .map(|grant| (grant.id, grant.client_id)))
    };
    let by_refresh_token = || async {
        Ok::<_, centaur_console_db::Error>(
            find_refresh_token_by_hash(pool, token)
                .await?
                .map(|refresh| (refresh.grant_id, refresh.client_id)),
        )
    };
    if access_first {
        if let Some(found) = by_access_token().await? {
            return Ok(Some(found));
        }
        by_refresh_token().await
    } else {
        if let Some(found) = by_refresh_token().await? {
            return Ok(Some(found));
        }
        by_access_token().await
    }
}

struct Grant<'a> {
    id: i64,
    client: &'a McpClient,
    user: &'a ConsoleUser,
    principal_id: i64,
    resource: &'a str,
    scopes: &'a [String],
    refresh_token: &'a str,
    /// The configured access-token lifetime, before the grant's cap.
    access_ttl: i64,
    /// The grant's absolute cap (Unix seconds), when it has one.
    expires_at: Option<i64>,
}

#[allow(clippy::result_large_err)]
fn jwt_signing_secret() -> Result<String, Response> {
    std::env::var("CENTAUR_JWT_SIGNING_SECRET")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                "CENTAUR_JWT_SIGNING_SECRET is not configured",
            )
        })
}

async fn render_token_response(
    pool: &sqlx::PgPool,
    grant: Grant<'_>,
    config: &ConsoleSessionConfig,
) -> Response {
    let secret = match jwt_signing_secret() {
        Ok(secret) => secret,
        Err(response) => return response,
    };
    // `exp` is capped against the grant's absolute `expires_at` at signing
    // time, so no access token outlives the grant it came from.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let Some(exp) = access_token_exp(now, grant.access_ttl, grant.expires_at) else {
        return invalid_grant("The grant has expired.");
    };
    let ttl = exp - now;
    let scope = grant.scopes.join(" ");
    let foreign_id = match principal_foreign_id(pool, grant.principal_id).await {
        Ok(Some(foreign_id)) => foreign_id,
        Ok(None) | Err(_) => {
            return ConsoleError::internal("the console principal is missing").into_response();
        }
    };
    let payload = AccessTokenClaims {
        iss: public_base_url(config),
        sub: model::User::oid(grant.user.id),
        aud: grant.resource,
        exp,
        nbf: now - 5,
        iat: now,
        jti: format!("mcpjwt_{}", random_hex(16)),
        scope: &scope,
        client_id: grant.client.public_client_id(),
        gid: model::McpOauthGrant::oid(grant.id),
        principal_id: model::Principal::oid(grant.principal_id),
        principal_foreign_id: foreign_id,
        email: &grant.user.email,
        name: grant
            .user
            .name
            .clone()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| grant.user.email.clone()),
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some("JWT".to_owned());
    let access_token = match EncodingKey::from_secret(secret.as_bytes())
        .and_then(|key| encode(&header, &payload, &key))
    {
        Ok(token) => token,
        Err(error) => return ConsoleError::internal(error).into_response(),
    };
    server_page(
        axum::Json(TokenPayload {
            access_token,
            token_type: "Bearer",
            expires_in: ttl,
            scope,
            refresh_token: grant.refresh_token.to_owned(),
        })
        .into_response(),
    )
}

/// The access token's claim set.
#[derive(serde::Serialize)]
struct AccessTokenClaims<'a> {
    iss: String,
    sub: String,
    aud: &'a str,
    exp: i64,
    nbf: i64,
    iat: i64,
    jti: String,
    scope: &'a str,
    client_id: String,
    /// The grant (`mog_...`): api-rs re-checks it on every session request and
    /// the revocation endpoint revokes it.
    gid: String,
    principal_id: String,
    principal_foreign_id: String,
    email: &'a str,
    name: String,
}

/// The token endpoint's RFC 6749 response.
#[derive(serde::Serialize)]
struct TokenPayload {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    scope: String,
    refresh_token: String,
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0; bytes];
    getrandom::fill(&mut buffer).expect("operating system randomness");
    hex::encode(buffer)
}

/// The access-token lifetime. The environment value is a strict positive
/// integer; an invalid value is a 400 from the token endpoint instead of a
/// prefix parse that read `"3600s"` as 3600 and fell back to the default for
/// anything non-positive.
fn access_token_ttl_seconds() -> Result<i64, String> {
    let raw = std::env::var("CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            console_env("MCP_ACCESS_TOKEN_TTL_SECONDS").filter(|value| !value.trim().is_empty())
        });
    let Some(raw) = raw else {
        return Ok(ACCESS_TOKEN_TTL_SECONDS);
    };
    match raw.trim().parse::<i64>() {
        Ok(value) if value > 0 => Ok(value),
        _ => Err("CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS must be a positive integer".to_owned()),
    }
}

struct Authorization {
    client: McpClient,
    redirect_uri: String,
    resource: String,
    scopes: Vec<String>,
    code_challenge: String,
    state: Option<String>,
    /// Whether the request is for session scopes.
    session: bool,
}

impl Authorization {
    fn hidden_fields(&self) -> Vec<(String, String)> {
        vec![
            ("response_type".to_owned(), "code".to_owned()),
            ("client_id".to_owned(), self.client.public_client_id()),
            ("redirect_uri".to_owned(), self.redirect_uri.clone()),
            ("scope".to_owned(), self.scopes.join(" ")),
            ("state".to_owned(), self.state.clone().unwrap_or_default()),
            ("resource".to_owned(), self.resource.clone()),
            ("code_challenge".to_owned(), self.code_challenge.clone()),
            ("code_challenge_method".to_owned(), "S256".to_owned()),
        ]
    }

    /// Whether consent needs the high-privilege acknowledgement.
    fn high_privilege(&self) -> bool {
        self.scopes.iter().any(|scope| scope == "sessions:write")
    }
}

// The checks in this function stay hand-written. Each failure is an OAuth error
// response that names an error code and, when the client is known and the
// redirect URI is registered, redirects to it; the checks stop at the first one
// reached, and one of them (`redirect_uri`) needs the stored client. garde's
// report carries neither an error code nor a redirect target and aggregates
// instead of stopping, so the rules that are expressible (`response_type` is
// `code`, `code_challenge_method` is `S256`, `code_challenge` is present, the
// scope list is supported) would only move behind a message-to-error-code table.
#[allow(clippy::result_large_err)]
async fn validate_authorization(
    pool: &sqlx::PgPool,
    params: &AuthorizationParams,
) -> Result<Authorization, Response> {
    let client_id = params.client_id.clone().unwrap_or_default();
    let client = match find_mcp_client(pool, &client_id).await {
        Ok(Some(client)) if !client.is_disabled() => client,
        Ok(_) => return Err(plain_error("Unknown client.")),
        Err(error) => return Err(ConsoleError::internal(error).into_response()),
    };
    let redirect_uri = params.redirect_uri.clone().unwrap_or_default();
    if params.response_type.as_deref() != Some("code") {
        return Err(authorization_redirect(
            &client,
            &redirect_uri,
            params.state.as_deref(),
            "unsupported_response_type",
            "Only response_type=code is supported.",
        ));
    }
    if !client.redirect_uri_allowed(&redirect_uri) {
        return Err(authorization_redirect(
            &client,
            &redirect_uri,
            params.state.as_deref(),
            "invalid_request",
            "redirect_uri is not registered for this client.",
        ));
    }
    if params.code_challenge_method.as_deref() != Some("S256") {
        return Err(authorization_redirect(
            &client,
            &redirect_uri,
            params.state.as_deref(),
            "invalid_request",
            "code_challenge_method must be S256.",
        ));
    }
    let code_challenge = params.code_challenge.clone().unwrap_or_default();
    if code_challenge.trim().is_empty() {
        return Err(authorization_redirect(
            &client,
            &redirect_uri,
            params.state.as_deref(),
            "invalid_request",
            "code_challenge is required.",
        ));
    }
    // Every requested scope must be one the client is registered for, and an
    // omitted `scope` means the client's own registered scopes, never the
    // `mcp:tools` default: a client registered only for `sessions:*` can never
    // obtain an uncapped `mcp:tools` grant.
    let allowed = client.allowed_scopes();
    let scopes = normalize_scope_param(params.scope.clone(), &[]);
    let scopes = if scopes.is_empty() {
        allowed.clone()
    } else {
        scopes
    };
    let redirect_error = |error: &str, description: &str| {
        authorization_redirect(
            &client,
            &redirect_uri,
            params.state.as_deref(),
            error,
            description,
        )
    };
    let session = scopes.iter().any(|scope| is_session_scope(scope));
    if session {
        if !session_oauth_enabled() {
            return Err(redirect_error(
                "invalid_scope",
                "Session OAuth is disabled.",
            ));
        }
        if !client.may_hold_session_scopes() {
            return Err(redirect_error(
                "unauthorized_client",
                "This client may not request session scopes.",
            ));
        }
    }
    let outside: Vec<&str> = scopes
        .iter()
        .filter(|scope| !SUPPORTED_SCOPES.contains(&scope.as_str()) || !allowed.contains(scope))
        .map(String::as_str)
        .collect();
    if scopes.is_empty() || !outside.is_empty() {
        return Err(redirect_error(
            "invalid_scope",
            &format!("Unsupported scope: {}.", outside.join(" ")),
        ));
    }
    if session {
        // Session scopes are never mixed with any other scope.
        let mixed: Vec<&str> = scopes
            .iter()
            .filter(|scope| !SESSION_SCOPES.contains(&scope.as_str()))
            .map(String::as_str)
            .collect();
        if !mixed.is_empty() {
            return Err(redirect_error(
                "invalid_scope",
                &format!("Unsupported scope: {}.", mixed.join(" ")),
            ));
        }
        // `redirect_uri_allowed` already matched a registered URI exactly; a
        // session grant additionally never leaves `https://`.
        if !strict_https_redirect_uri(&redirect_uri) {
            return Err(redirect_error(
                "invalid_request",
                "Session scopes require an https redirect_uri.",
            ));
        }
    } else {
        let unsupported: Vec<&str> = scopes
            .iter()
            .filter(|scope| !DEFAULT_SCOPES.contains(&scope.as_str()))
            .map(String::as_str)
            .collect();
        if !unsupported.is_empty() {
            return Err(redirect_error(
                "invalid_scope",
                &format!("Unsupported scope: {}.", unsupported.join(" ")),
            ));
        }
    }
    let resource = match resolve_requested_resource(params.resource.as_deref(), session) {
        Some(resource) => resource,
        None => {
            return Err(redirect_error(
                "invalid_target",
                if session {
                    "resource must be the session API resource."
                } else {
                    "resource is required."
                },
            ));
        }
    };
    Ok(Authorization {
        client,
        redirect_uri,
        resource,
        scopes,
        code_challenge,
        state: params.state.clone(),
        session,
    })
}

fn authorization_redirect(
    client: &McpClient,
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Response {
    if client.id > 0 && client.redirect_uri_allowed(redirect_uri) {
        let mut params = vec![("error", error), ("error_description", description)];
        if let Some(state) = state.filter(|value| !value.trim().is_empty()) {
            params.push(("state", state));
        }
        return redirect_with_params(redirect_uri, &params);
    }
    plain_error(description)
}

fn success_redirect(redirect_uri: &str, state: Option<&str>, code: &str) -> Response {
    let mut params = vec![("code", code)];
    if let Some(state) = state.filter(|value| !value.trim().is_empty()) {
        params.push(("state", state));
    }
    redirect_with_params(redirect_uri, &params)
}

fn redirect_with_params(redirect_uri: &str, params: &[(&str, &str)]) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        return plain_error("The redirect URI is invalid.");
    };
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
    }
    redirect(url.as_str(), &[], Some(SERVER_PAGE_CSP))
}

fn plain_error(message: &str) -> Response {
    let mut response = (StatusCode::BAD_REQUEST, message.to_owned()).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    server_page(response)
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    server_page(
        (
            status,
            axum::Json(OAuthErrorPayload {
                error,
                error_description: description,
            }),
        )
            .into_response(),
    )
}

/// RFC 6749 section 5.2's error body: this endpoint's wire contract, not
/// Console's `{"error":{"message":...}}` envelope.
#[derive(serde::Serialize)]
struct OAuthErrorPayload<'a> {
    error: &'a str,
    error_description: &'a str,
}

fn invalid_grant(description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description)
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert("pragma", HeaderValue::from_static("no-cache"));
    response
}

/// A consent-form post must carry the configured Console public origin
/// verbatim. A missing Origin and `Origin: null` are both refused, matching
/// the console JSON API.
fn origin_valid(headers: &HeaderMap, config: &ConsoleSessionConfig) -> bool {
    request_origin(headers) == Some(config.public_origin())
}

fn csrf_rejection() -> Response {
    crate::console::pages::server_error_page(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Your request was rejected",
        "The consent form could not be verified. Go back and try again.",
        None,
    )
}

fn normalize_list(values: Option<Vec<String>>, default: &[&str]) -> Vec<String> {
    let values = values
        .unwrap_or_default()
        .into_iter()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    if values.is_empty() {
        default.iter().map(|value| (*value).to_owned()).collect()
    } else {
        values
    }
}

fn normalize_scope_param(value: Option<String>, default: &[&str]) -> Vec<String> {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return default.iter().map(|value| (*value).to_owned()).collect();
    };
    value
        .split(|character: char| character == ',' || character.is_whitespace())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

fn pkce_valid(challenge: &str, verifier: &str) -> bool {
    if verifier.trim().is_empty() {
        return false;
    }
    let actual = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    actual.as_bytes().ct_eq(challenge.as_bytes()).unwrap_u8() == 1
}

/// The resource the grant is for. An `mcp:tools` request may omit it or name
/// the configured MCP endpoint in any equivalent spelling. A session request
/// must name the session resource exactly: no default, no normalization.
fn resolve_requested_resource(requested: Option<&str>, session: bool) -> Option<String> {
    if session {
        let expected = session_resource_url()?;
        return (requested == Some(expected.as_str())).then_some(expected);
    }
    let configured = normalize_mcp_resource_url(&configured_mcp_resource_url()?)?;
    // Blank values defer to the configured resource.
    if let Some(requested) = requested.filter(|value| !value.trim().is_empty())
        && normalize_mcp_resource_url(requested).as_deref() != Some(configured.as_str())
    {
        return None;
    }
    Some(configured)
}

fn configured_mcp_resource_url() -> Option<String> {
    std::env::var("CENTAUR_MCP_PUBLIC_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| console_env("MCP_PUBLIC_URL").filter(|value| !value.trim().is_empty()))
}

fn normalize_mcp_resource_url(value: &str) -> Option<String> {
    let mut url = Url::parse(value.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    url.set_fragment(None);
    let path = url.path().trim_end_matches('/').to_owned();
    let path = if path.ends_with("/mcp") {
        path
    } else {
        format!("{path}/mcp")
    };
    url.set_path(&path);
    let value = url.to_string();
    Some(value.strip_suffix('?').unwrap_or(&value).to_owned())
}

fn redirect_host(value: &str) -> String {
    Url::parse(value)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// What the consent page shows.
struct ConsentView<'a> {
    client_name: &'a str,
    redirect_host: &'a str,
    resource: &'a str,
    scopes: &'a [String],
    email: &'a str,
    admin_registered: bool,
    form_fields: &'a [(String, String)],
}

/// The plain-language meaning of a scope on the consent page.
fn scope_description(scope: &str) -> &'static str {
    match scope {
        "mcp:tools" => "Use Centaur tools through MCP as you.",
        "sessions:read" => "Read your Centaur sessions and follow their live events.",
        "sessions:write" => {
            "Start and run your Centaur sessions as you: send messages, run turns, \
             interrupt them, and release their sandboxes."
        }
        _ => "An unrecognized permission.",
    }
}

fn consent_html(view: &ConsentView<'_>) -> String {
    let mut fields = String::new();
    for (name, value) in view.form_fields {
        fields.push_str(&format!(
            "<input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
            escape_html(name),
            escape_html(value)
        ));
    }
    let mut scopes = String::new();
    for scope in view.scopes {
        scopes.push_str(&format!(
            "        <li>{} <span class=\"oauth-scope-name\">{}</span></li>\n",
            escape_html(scope_description(scope)),
            escape_html(scope)
        ));
    }
    let high_privilege = view.scopes.iter().any(|scope| scope == "sessions:write");
    let warning = if high_privilege {
        "  <div class=\"oauth-warning\" role=\"alert\">\n\
    <p class=\"oauth-warning-title\">High-privilege access</p>\n\
    <p>This app will be able to act as you in Centaur: it can start sessions, send them \
messages, and run turns with your tools and credentials. Only allow apps you trust. You can \
revoke access at any time from Connected apps in the Console.</p>\n\
  </div>\n"
    } else {
        ""
    };
    let acknowledge = if high_privilege {
        "    <label class=\"oauth-acknowledge\">\n\
      <input type=\"checkbox\" name=\"acknowledge_high_privilege\" value=\"yes\" required>\n\
      <span>I understand this app can act as me in Centaur.</span>\n\
    </label>\n"
    } else {
        ""
    };
    let registered = if view.admin_registered {
        "\n    <p class=\"oauth-client-host\">Registered by a Console administrator.</p>"
    } else {
        ""
    };
    let subtitle = if view.resource.ends_with("/api/session") {
        "Authorize access to your sessions."
    } else {
        "Authorize MCP access."
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\">\n\
    <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
    <title>Authorize App · Centaur Console</title>\n\
    <meta name=\"color-scheme\" content=\"dark light\">\n\
    <meta name=\"theme-color\" content=\"#0a0a0c\" media=\"(prefers-color-scheme: dark)\">\n\
    <meta name=\"theme-color\" content=\"#ffffff\" media=\"(prefers-color-scheme: light)\">\n\
    <link rel=\"icon\" href=\"/icon.svg\" type=\"image/svg+xml\">\n\
    <link rel=\"stylesheet\" href=\"{css}\">\n  </head>\n\n  <body>\n\
    <main class=\"oauth-main\">\n      <div class=\"oauth-column\">\n\
<div class=\"oauth-header\">\n  <img src=\"{logo}\" alt=\"Centaur\" class=\"oauth-logo\" width=\"497\" height=\"127\">\n\
  <p class=\"oauth-subtitle\">{subtitle}</p>\n</div>\n\n\
<section class=\"oauth-card\" aria-labelledby=\"oauth-client-name\">\n  <div>\n\
    <h1 id=\"oauth-client-name\" class=\"oauth-client-name\">{client}</h1>\n\
    <p class=\"oauth-client-host\">{host}</p>{registered}\n  </div>\n\n\
  <dl class=\"oauth-details\">\n    <div>\n      <dt>This app will be able to</dt>\n      <dd>\n\
      <ul class=\"oauth-scope-list\">\n{scopes}      </ul>\n      </dd>\n    </div>\n\
    <div>\n      <dt>Resource</dt>\n      <dd>{resource}</dd>\n    </div>\n\
    <div>\n      <dt>Signed in as</dt>\n      <dd>{email}</dd>\n    </div>\n  </dl>\n\n\
{warning}\
  <form class=\"oauth-form\" action=\"/mcp/oauth/authorize\" accept-charset=\"UTF-8\" method=\"post\">\n\
{fields}{acknowledge}\n    <div class=\"oauth-actions\">\n\
      <button type=\"submit\" name=\"decision\" value=\"deny\" class=\"oauth-button oauth-button-outline\" formnovalidate>Deny</button>\n\
      <button type=\"submit\" name=\"decision\" value=\"approve\" class=\"oauth-button oauth-button-primary\">Allow</button>\n\
    </div>\n  </form>\n</section>\n\
      </div>\n    </main>\n  </body>\n</html>\n",
        css = asset_path("oauth.css"),
        logo = asset_path("centaur-lockup-white.svg"),
        client = escape_html(view.client_name),
        host = escape_html(view.redirect_host),
        resource = escape_html(view.resource),
        email = escape_html(view.email),
    )
}

fn asset_path(name: &str) -> String {
    assets::path(name).unwrap_or_else(|| format!("/assets/oauth-page/{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn access_token_ttl_is_a_strict_positive_integer() {
        let _guard = ENV_LOCK.lock().unwrap();
        // SAFETY: the lock serializes this test's process-environment mutation.
        unsafe { std::env::set_var("CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS", "3600") };
        assert_eq!(access_token_ttl_seconds(), Ok(3600));
        // SAFETY: see above.
        unsafe { std::env::set_var("CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS", " 120 ") };
        assert_eq!(access_token_ttl_seconds(), Ok(120));
        for invalid in ["3600s", "nope", "0", "-5", "1_000"] {
            // SAFETY: see above.
            unsafe { std::env::set_var("CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS", invalid) };
            let error = access_token_ttl_seconds().unwrap_err();
            assert_eq!(
                error, "CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS must be a positive integer",
                "{invalid}"
            );
        }
        // SAFETY: see above.
        unsafe { std::env::remove_var("CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS") };
    }

    #[test]
    fn resource_requires_the_configured_mcp_endpoint() {
        // `normalize_mcp_resource_url` is the fail-closed audience check.
        assert_eq!(
            normalize_mcp_resource_url("https://console.example/base/"),
            Some("https://console.example/base/mcp".to_owned())
        );
        assert_eq!(
            normalize_mcp_resource_url("https://console.example/mcp/?x=1"),
            Some("https://console.example/mcp?x=1".to_owned())
        );
        assert_eq!(normalize_mcp_resource_url("ftp://console.example"), None);
    }

    #[test]
    fn scopes_split_on_commas_and_spaces_and_default_when_blank() {
        assert_eq!(
            normalize_scope_param(Some("mcp:tools,other".to_owned()), &["mcp:tools"]),
            vec!["mcp:tools", "other"]
        );
        assert_eq!(
            normalize_scope_param(Some("  ".to_owned()), &["mcp:tools"]),
            vec!["mcp:tools"]
        );
    }

    fn registration_valid(body: serde_json::Value) -> bool {
        let request: RegisterRequest = serde_json::from_value(body).unwrap();
        let redirect_uris = normalize_list(request.redirect_uris, &[]);
        let grant_types = normalize_list(request.grant_types, &DEFAULT_GRANT_TYPES);
        let response_types = normalize_list(request.response_types, &DEFAULT_RESPONSE_TYPES);
        let scopes = normalize_scope_param(request.scope, &DEFAULT_SCOPES);
        validate_registration(&redirect_uris, &grant_types, &response_types, &scopes).is_ok()
    }

    #[test]
    fn registration_keeps_the_client_metadata_rules() {
        for accepted in [
            serde_json::json!({ "redirect_uris": ["https://example.test/cb"] }),
            serde_json::json!({
                "redirect_uris": ["http://127.0.0.1:9/cb"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": "mcp:tools",
            }),
        ] {
            assert!(registration_valid(accepted.clone()), "{accepted}");
        }
        for rejected in [
            serde_json::json!({ "redirect_uris": [] }),
            serde_json::json!({ "redirect_uris": ["", "  "] }),
            serde_json::json!({ "redirect_uris": ["http://evil.example.test/cb"] }),
            serde_json::json!({
                "redirect_uris": ["https://example.test/cb"],
                "grant_types": ["nope"],
            }),
            serde_json::json!({
                "redirect_uris": ["https://example.test/cb"],
                "response_types": ["token"],
            }),
            serde_json::json!({
                "redirect_uris": ["https://example.test/cb"],
                "scope": "other",
            }),
        ] {
            assert!(!registration_valid(rejected.clone()), "{rejected}");
        }
    }

    #[test]
    fn registration_normalizes_the_lists_before_validating() {
        let request: RegisterRequest = serde_json::from_value(serde_json::json!({
            "redirect_uris": [" http://127.0.0.1:9/cb "],
            "grant_types": [" authorization_code ", ""],
        }))
        .unwrap();
        let redirect_uris = normalize_list(request.redirect_uris, &[]);
        let grant_types = normalize_list(request.grant_types, &DEFAULT_GRANT_TYPES);
        let response_types = normalize_list(request.response_types, &DEFAULT_RESPONSE_TYPES);
        let scopes = normalize_scope_param(request.scope, &DEFAULT_SCOPES);
        assert!(
            validate_registration(&redirect_uris, &grant_types, &response_types, &scopes).is_ok()
        );
        assert_eq!(redirect_uris, ["http://127.0.0.1:9/cb"]);
        assert_eq!(grant_types, ["authorization_code"]);
        // Absent lists and a blank scope take the model's defaults.
        assert_eq!(response_types, DEFAULT_RESPONSE_TYPES.map(str::to_owned));
        assert_eq!(scopes, DEFAULT_SCOPES.map(str::to_owned));
    }

    #[test]
    fn redirect_errors_keep_the_existing_query() {
        let response = authorization_redirect(
            &McpClient {
                id: 1,
                redirect_uris: vec!["http://127.0.0.1/cb?z=9&a=1".to_owned()],
                ..McpClient::default()
            },
            "http://127.0.0.1/cb?z=9&a=1",
            Some("state value"),
            "access_denied",
            "The user denied the authorization request.",
        );
        let location = response
            .headers()
            .get(axum::http::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap();
        assert_eq!(
            location,
            "http://127.0.0.1/cb?z=9&a=1&error=access_denied&error_description=The+user+denied+the+authorization+request.&state=state+value"
        );
    }

    #[test]
    fn consent_origin_requires_an_exact_public_origin() {
        let config = ConsoleSessionConfig::from_settings(
            Some("test-only-console-session-secret-0000000000000000000000000000000000000000000000000000"),
            Some("https://console.example.test"),
        )
        .unwrap()
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::ORIGIN,
            "https://console.example.test".parse().unwrap(),
        );
        assert!(origin_valid(&headers, &config));
        assert!(!origin_valid(&HeaderMap::new(), &config));
        let mut null_origin = HeaderMap::new();
        null_origin.insert(axum::http::header::ORIGIN, "null".parse().unwrap());
        assert!(!origin_valid(&null_origin, &config));
        let mut cross_origin = HeaderMap::new();
        cross_origin.insert(
            axum::http::header::ORIGIN,
            "https://evil.example.test".parse().unwrap(),
        );
        assert!(!origin_valid(&cross_origin, &config));
    }

    fn consent(scopes: &[&str], resource: &str) -> String {
        let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        consent_html(&ConsentView {
            client_name: "Client <b>",
            redirect_host: "client.example",
            resource,
            scopes: &scopes,
            email: "operator@example.test",
            admin_registered: false,
            form_fields: &[("response_type".to_owned(), "code".to_owned())],
        })
    }

    #[test]
    fn consent_form_carries_the_authorization_fields() {
        let html = consent(&["mcp:tools"], "https://console.example/mcp");
        assert!(html.contains("action=\"/mcp/oauth/authorize\""));
        assert!(html.contains("name=\"response_type\" value=\"code\""));
        assert!(html.contains("name=\"decision\" value=\"deny\""));
        assert!(html.contains("name=\"decision\" value=\"approve\""));
        assert!(html.contains("Client &lt;b&gt;"));
        assert!(html.contains("Use Centaur tools through MCP as you."));
        // A low-privilege request has no warning and no acknowledgement.
        assert!(!html.contains("role=\"alert\""));
        assert!(!html.contains("acknowledge_high_privilege"));
    }

    #[test]
    fn consent_for_sessions_write_warns_and_requires_an_acknowledgement() {
        let html = consent(
            &["sessions:read", "sessions:write"],
            "https://api.example.test/api/session",
        );
        assert!(html.contains("class=\"oauth-warning\" role=\"alert\""));
        assert!(html.contains("High-privilege access"));
        assert!(html.contains(
            "<input type=\"checkbox\" name=\"acknowledge_high_privilege\" value=\"yes\" required>"
        ));
        assert!(html.contains("Read your Centaur sessions and follow their live events."));
        assert!(html.contains("Start and run your Centaur sessions as you"));
        assert!(html.contains("Authorize access to your sessions."));
        // Denying never needs the box ticked.
        assert!(
            html.contains(
                "value=\"deny\" class=\"oauth-button oauth-button-outline\" formnovalidate"
            )
        );

        let read_only = consent(&["sessions:read"], "https://api.example.test/api/session");
        assert!(!read_only.contains("role=\"alert\""));
        assert!(!read_only.contains("acknowledge_high_privilege"));
    }

    fn basic(id: &str, secret: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
        headers.insert(AUTHORIZATION, format!("Basic {encoded}").parse().unwrap());
        headers
    }

    #[test]
    fn client_credentials_come_from_basic_or_the_form_but_not_both() {
        assert_eq!(
            presented_client(&basic("moc_x", "mcpcs_s%3Acret"), None, None).unwrap(),
            PresentedClient {
                client_id: "moc_x".to_owned(),
                secret: Some("mcpcs_s:cret".to_owned()),
            }
        );
        assert_eq!(
            presented_client(&HeaderMap::new(), Some("moc_x"), Some("mcpcs_secret")).unwrap(),
            PresentedClient {
                client_id: "moc_x".to_owned(),
                secret: Some("mcpcs_secret".to_owned()),
            }
        );
        assert_eq!(
            presented_client(&HeaderMap::new(), Some("moc_x"), None).unwrap(),
            PresentedClient {
                client_id: "moc_x".to_owned(),
                secret: None,
            }
        );
        let both = presented_client(&basic("moc_x", "s"), None, Some("s")).unwrap_err();
        assert_eq!(both.status(), StatusCode::BAD_REQUEST);
        let mismatched = presented_client(&basic("moc_x", "s"), Some("moc_y"), None).unwrap_err();
        assert_eq!(mismatched.status(), StatusCode::UNAUTHORIZED);
        assert!(mismatched.headers().contains_key(WWW_AUTHENTICATE));
        let mut garbage = HeaderMap::new();
        garbage.insert(AUTHORIZATION, "Basic !!!".parse().unwrap());
        assert_eq!(
            presented_client(&garbage, None, None).unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn session_resources_must_match_exactly() {
        let _guard = crate::mcp::MCP_ENV_LOCK.lock().unwrap();
        // SAFETY: the lock serializes this test's process-environment mutation.
        unsafe { std::env::set_var("CENTAUR_MCP_PUBLIC_URL", "https://api.example.test/mcp") };
        assert_eq!(
            resolve_requested_resource(Some("https://api.example.test/api/session"), true),
            Some("https://api.example.test/api/session".to_owned())
        );
        for refused in [
            None,
            Some(""),
            Some("https://api.example.test/api/session/"),
            Some("https://API.example.test/api/session"),
            Some("https://api.example.test/mcp"),
            Some("https://api.example.test/api/session#x"),
        ] {
            assert_eq!(
                resolve_requested_resource(refused, true),
                None,
                "{refused:?}"
            );
        }
        // SAFETY: see above.
        unsafe { std::env::remove_var("CENTAUR_MCP_PUBLIC_URL") };
    }

    #[test]
    fn access_tokens_never_outlive_their_grant() {
        let now = 1_000_000;
        assert_eq!(access_token_exp(now, 900, None), Some(now + 900));
        assert_eq!(
            access_token_exp(now, 900, Some(now + 30 * 24 * 3600)),
            Some(now + 900)
        );
        // The cap is the grant's absolute expiry at signing time.
        assert_eq!(access_token_exp(now, 900, Some(now + 120)), Some(now + 120));
        assert_eq!(access_token_exp(now, 900, Some(now + 1)), Some(now + 1));
        // A grant whose cap has passed signs nothing.
        assert_eq!(access_token_exp(now, 900, Some(now)), None);
        assert_eq!(access_token_exp(now, 900, Some(now - 5)), None);
    }
}
