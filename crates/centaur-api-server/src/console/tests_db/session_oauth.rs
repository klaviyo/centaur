//! Database-backed tests for session OAuth: confidential clients, consent,
//! the token and revocation endpoints, Connected apps, and api-rs's handling
//! of the resulting user tokens.
//!
//! Every test holds `MCP_ENV_LOCK` for its whole body because the feature is
//! configured by process environment (`CENTAUR_SESSION_OAUTH_*`,
//! `CENTAUR_MCP_PUBLIC_URL`, the JWT signing secret) that other tests read.

use std::sync::{Arc, MutexGuard};

use async_trait::async_trait;
use base64::Engine as _;
use centaur_iron_control::{IronControlError, Principal};
use centaur_sandbox_core::{
    ObservedSandbox, SandboxBackend, SandboxError, SandboxHandle, SandboxId, SandboxIo,
    SandboxResult, SandboxSpec, SandboxStatus,
};
use centaur_session_core::{HarnessType, ThreadKey};
use centaur_session_runtime::{SandboxRuntime, SessionPrincipalRegistrar, SessionRuntime};
use centaur_session_sqlx::PgSessionStore;

use super::*;
use crate::console::session_cookie::{ConsoleSession, SignInMethod};

const JWT_SIGNING_SECRET: &str = "test-only-session-oauth-signing-secret";
const MCP_PUBLIC_URL: &str = "https://api.example.test/mcp";
const SESSION_RESOURCE: &str = "https://api.example.test/api/session";
const REDIRECT_URI: &str = "https://bridge.example.test/oauth/callback";
const VERIFIER: &str = "test-only-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
const INTERNAL_HOST: &str = "api.internal.test";

/// The lifetime settings the token endpoint and api-rs read.
const OAUTH_TTL_VARS: [&str; 6] = [
    "CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS",
    "CENTAUR_CONSOLE_MCP_ACCESS_TOKEN_TTL_SECONDS",
    "CENTAUR_SESSION_OAUTH_ACCESS_TOKEN_TTL_SECONDS",
    "CENTAUR_SESSION_OAUTH_REFRESH_IDLE_SECONDS",
    "CENTAUR_SESSION_OAUTH_GRANT_MAX_SECONDS",
    "CENTAUR_SESSION_OAUTH_MAX_EXECUTION_DURATION_MS",
];

/// Holds the environment lock and restores every variable it set.
struct OAuthEnv {
    saved: Vec<(&'static str, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl OAuthEnv {
    fn new() -> Self {
        let lock = crate::mcp::MCP_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut env = Self {
            saved: Vec::new(),
            _lock: lock,
        };
        env.set("CENTAUR_SESSION_OAUTH_ENABLED", Some("true"));
        env.set("CENTAUR_SESSION_OAUTH_REQUIRE_SSO", None);
        env.set("CENTAUR_MCP_PUBLIC_URL", Some(MCP_PUBLIC_URL));
        env.set(
            "CENTAUR_CONSOLE_PUBLIC_URL",
            Some("https://console.example.test"),
        );
        env.set("CENTAUR_JWT_SIGNING_SECRET", Some(JWT_SIGNING_SECRET));
        // Every lifetime starts at its default, whatever the process or an
        // earlier test left behind; a test that needs another sets it.
        for ttl in OAUTH_TTL_VARS {
            env.set(ttl, None);
        }
        env
    }

    fn set(&mut self, name: &'static str, value: Option<&str>) {
        if !self.saved.iter().any(|(saved, _)| *saved == name) {
            self.saved.push((name, env::var(name).ok()));
        }
        // SAFETY: every test that mutates these variables holds MCP_ENV_LOCK.
        unsafe {
            match value {
                Some(value) => env::set_var(name, value),
                None => env::remove_var(name),
            }
        }
    }
}

impl Drop for OAuthEnv {
    fn drop(&mut self) {
        for (name, value) in self.saved.drain(..) {
            // SAFETY: the lock is held until after this runs.
            unsafe {
                match value {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
        }
    }
}

fn session_config() -> ConsoleSessionConfig {
    ConsoleSessionConfig::from_settings(Some(SESSION_SECRET), Some("https://console.example.test"))
        .unwrap()
        .unwrap()
}

fn cookie_for(user_id: i64, method: SignInMethod) -> String {
    let header = session_config()
        .cookie()
        .set_cookie_header(&ConsoleSession::signed_in(user_id, method))
        .unwrap();
    header
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn challenge() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

fn basic(client_id: &str, secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    )
}

fn location(response: &Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn query_param(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

async fn text_body(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

fn jwt_claims(token: &str) -> Value {
    crate::api_jwt::decode_jwt_payload(token).unwrap()
}

/// Registers a confidential client through the admin Console API.
async fn register_client(
    app: &Router,
    fixture: &Fixture,
    scopes: &[&str],
) -> (String, String, Value) {
    let admin_cookie = cookie_for(fixture.admin, SignInMethod::Sso);
    let response = send(
        app,
        request(
            Method::POST,
            "/api/v1/console/mcp_oauth_clients",
            &[
                origin(),
                ("cookie", admin_cookie.as_str()),
                ("content-type", "application/json"),
            ],
            Body::from(
                json!({ "data": {
                    "name": fixture.name("bridge"),
                    "redirect_uris": [REDIRECT_URI],
                    "scopes": scopes,
                }})
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let body = json_body(response).await;
    let data = body["data"].clone();
    assert!(data.get("client_secret_digest").is_none());
    (
        data["id"].as_str().unwrap().to_owned(),
        data["client_secret"].as_str().unwrap().to_owned(),
        data,
    )
}

fn authorize_fields<'a>(
    client_id: &'a str,
    scope: &'a str,
    challenge: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("scope", scope),
        ("state", "state-1"),
        ("resource", SESSION_RESOURCE),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]
}

fn authorize_uri(fields: &[(&str, &str)]) -> String {
    let query = fields
        .iter()
        .map(|(name, value)| format!("{name}={}", urlencoding::encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    format!("/mcp/oauth/authorize?{query}")
}

/// Consents as `user_id` (signed in with SSO) and returns the code.
async fn consent(app: &Router, user_id: i64, client_id: &str, scope: &str) -> String {
    let challenge = challenge();
    let mut fields = authorize_fields(client_id, scope, &challenge);
    fields.push(("decision", "approve"));
    fields.push(("acknowledge_high_privilege", "yes"));
    let cookie = cookie_for(user_id, SignInMethod::Sso);
    let response = send(
        app,
        request(
            Method::POST,
            "/mcp/oauth/authorize",
            &[
                origin(),
                ("cookie", cookie.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&fields),
        ),
    )
    .await;
    let location = location(&response);
    assert!(
        location.starts_with(REDIRECT_URI),
        "consent redirected to {location:?} ({})",
        response.status()
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some("state-1"));
    query_param(&location, "code").expect("an authorization code")
}

async fn token_request(app: &Router, auth: Option<&str>, fields: &[(&str, &str)]) -> Response {
    token_request_on(app, CONSOLE_HOST, auth, fields).await
}

async fn token_request_on(
    app: &Router,
    host: &str,
    auth: Option<&str>,
    fields: &[(&str, &str)],
) -> Response {
    let mut headers = vec![
        ("host", host),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    if let Some(auth) = auth {
        headers.push(("authorization", auth));
    }
    send(
        app,
        request(Method::POST, "/mcp/oauth/token", &headers, form(fields)),
    )
    .await
}

/// Exchanges `code` with HTTP Basic and returns the token response body.
async fn exchange(app: &Router, client_id: &str, secret: &str, code: &str) -> Value {
    let response = token_request(
        app,
        Some(&basic(client_id, secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    json_body(response).await
}

async fn refresh(app: &Router, client_id: &str, secret: &str, refresh_token: &str) -> Response {
    token_request(
        app,
        Some(&basic(client_id, secret)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ],
    )
    .await
}

async fn grant_state(pool: &PgPool, grant_oid: &str) -> (Option<String>, bool) {
    let id = centaur_console_db::decode_oid("mog", grant_oid).unwrap();
    sqlx::query_as(
        "SELECT revoked_reason, revoked_at IS NOT NULL FROM mcp_oauth_grants WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_dynamic_registration_cannot_obtain_session_scopes() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let _env = OAuthEnv::new();
    let app = app(&fixture);
    for scope in ["sessions:read", "sessions:write", "mcp:tools sessions:read"] {
        let response = send(
            &app,
            request(
                Method::POST,
                "/mcp/oauth/register",
                &[("content-type", "application/json")],
                Body::from(json!({ "redirect_uris": [REDIRECT_URI], "scope": scope }).to_string()),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{scope}");
        assert_eq!(
            json_body(response).await["error"],
            "invalid_client_metadata"
        );
    }
    // A public client registered for mcp:tools cannot ask for a session scope.
    let response = send(
        &app,
        request(
            Method::POST,
            "/mcp/oauth/register",
            &[("content-type", "application/json")],
            Body::from(json!({ "redirect_uris": [REDIRECT_URI] }).to_string()),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let registered = json_body(response).await;
    assert_eq!(registered["token_endpoint_auth_method"], "none");
    let client_id = registered["client_id"].as_str().unwrap().to_owned();
    let challenge = challenge();
    let fields = authorize_fields(&client_id, "sessions:read", &challenge);
    let (user, _) = fixture.user("dcr-user", "active", false).await;
    let cookie = cookie_for(user, SignInMethod::Sso);
    let response = send(
        &app,
        request(
            Method::GET,
            &authorize_uri(&fields),
            &[("cookie", cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(
        query_param(&location(&response), "error").as_deref(),
        Some("unauthorized_client")
    );

    // Metadata advertises confidential auth and revocation, but not the
    // session scopes.
    let metadata = json_body(
        send(
            &app,
            request(
                Method::GET,
                "/.well-known/oauth-authorization-server",
                &[],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(
        metadata["token_endpoint_auth_methods_supported"],
        json!(["none", "client_secret_basic"])
    );
    assert_eq!(
        metadata["revocation_endpoint_auth_methods_supported"],
        json!(["none", "client_secret_basic"])
    );
    assert_eq!(
        metadata["revocation_endpoint"],
        "https://console.example.test/mcp/oauth/revoke"
    );
    assert_eq!(metadata["scopes_supported"], json!(["mcp:tools"]));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_consent_requires_sso_and_the_high_privilege_acknowledgement() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let mut env = OAuthEnv::new();
    let app = app(&fixture);
    let (client_id, _, _) =
        register_client(&app, &fixture, &["sessions:read", "sessions:write"]).await;
    let (user, _) = fixture.user("consenting", "active", false).await;
    let challenge = challenge();
    let fields = authorize_fields(&client_id, "sessions:read sessions:write", &challenge);
    let uri = authorize_uri(&fields);

    // A password session may not delegate session scopes.
    let password = cookie_for(user, SignInMethod::Password);
    let response = send(
        &app,
        request(
            Method::GET,
            &uri,
            &[("cookie", password.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        text_body(response)
            .await
            .contains("Single sign-on required")
    );
    let mut approve_fields = fields.clone();
    approve_fields.push(("decision", "approve"));
    approve_fields.push(("acknowledge_high_privilege", "yes"));
    let response = send(
        &app,
        request(
            Method::POST,
            "/mcp/oauth/authorize",
            &[
                origin(),
                ("cookie", password.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&approve_fields),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The SSO gate can be turned off.
    env.set("CENTAUR_SESSION_OAUTH_REQUIRE_SSO", Some("false"));
    let response = send(
        &app,
        request(
            Method::GET,
            &uri,
            &[("cookie", password.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    env.set("CENTAUR_SESSION_OAUTH_REQUIRE_SSO", None);

    // An SSO session sees the warning and the required checkbox.
    let sso = cookie_for(user, SignInMethod::Sso);
    let response = send(
        &app,
        request(
            Method::GET,
            &uri,
            &[("cookie", sso.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = text_body(response).await;
    assert!(html.contains("role=\"alert\""));
    assert!(html.contains("name=\"acknowledge_high_privilege\" value=\"yes\" required"));
    assert!(html.contains("Registered by a Console administrator."));

    // Approving without the acknowledgement is refused; denying never needs it.
    let mut unacknowledged = fields.clone();
    unacknowledged.push(("decision", "approve"));
    let response = send(
        &app,
        request(
            Method::POST,
            "/mcp/oauth/authorize",
            &[
                origin(),
                ("cookie", sso.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&unacknowledged),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let mut denied = fields.clone();
    denied.push(("decision", "deny"));
    let response = send(
        &app,
        request(
            Method::POST,
            "/mcp/oauth/authorize",
            &[
                origin(),
                ("cookie", sso.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&denied),
        ),
    )
    .await;
    assert_eq!(
        query_param(&location(&response), "error").as_deref(),
        Some("access_denied")
    );

    // Session requests are held to the exact resource and https redirect.
    for (name, value) in [
        ("resource", "https://api.example.test/api/session/"),
        ("resource", MCP_PUBLIC_URL),
        ("scope", "sessions:read mcp:tools"),
    ] {
        let mut altered: Vec<(&str, &str)> = fields
            .iter()
            .copied()
            .filter(|(field, _)| *field != name)
            .collect();
        altered.push((name, value));
        let response = send(
            &app,
            request(
                Method::GET,
                &authorize_uri(&altered),
                &[("cookie", sso.as_str())],
                Body::empty(),
            ),
        )
        .await;
        let error = query_param(&location(&response), "error");
        assert!(
            matches!(error.as_deref(), Some("invalid_target" | "invalid_scope")),
            "{name}={value}: {error:?}"
        );
    }
    let mut unregistered: Vec<(&str, &str)> = fields
        .iter()
        .copied()
        .filter(|(field, _)| *field != "redirect_uri")
        .collect();
    unregistered.push((
        "redirect_uri",
        "https://bridge.example.test/oauth/callback?x=1",
    ));
    let response = send(
        &app,
        request(
            Method::GET,
            &authorize_uri(&unregistered),
            &[("cookie", sso.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(location(&response).is_empty());

    // The kill switch refuses session scopes outright.
    env.set("CENTAUR_SESSION_OAUTH_ENABLED", Some("false"));
    let response = send(
        &app,
        request(
            Method::GET,
            &uri,
            &[("cookie", sso.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(
        query_param(&location(&response), "error").as_deref(),
        Some("invalid_scope")
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_confidential_clients_authenticate_and_replay_revokes_the_family() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let _env = OAuthEnv::new();
    let app = app(&fixture);
    let (client_id, secret, _) =
        register_client(&app, &fixture, &["sessions:read", "sessions:write"]).await;
    let (user, email) = fixture.user("token-user", "active", false).await;

    // A code exchange must authenticate the client.
    let code = consent(&app, user, &client_id, "sessions:read sessions:write").await;
    let exchange_fields = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", VERIFIER),
        ("client_id", client_id.as_str()),
    ];
    for auth in [None, Some(basic(&client_id, "mcpcs_wrong"))] {
        let response = token_request(&app, auth.as_deref(), &exchange_fields).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("Basic")
        );
        assert_eq!(json_body(response).await["error"], "invalid_client");
    }
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    assert_eq!(tokens["expires_in"], 900);
    assert_eq!(tokens["scope"], "sessions:read sessions:write");
    let claims = jwt_claims(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], SESSION_RESOURCE);
    assert_eq!(claims["client_id"], client_id);
    assert_eq!(claims["sub"], oid("usr", user));
    assert_eq!(claims["email"], email);
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        900
    );
    let grant = claims["gid"].as_str().unwrap().to_owned();
    assert!(grant.starts_with("mog_"));
    let first_refresh = tokens["refresh_token"].as_str().unwrap().to_owned();

    // The grant's absolute cap and the refresh idle window are recorded.
    let (cap_days, idle_days): (f64, f64) = sqlx::query_as(
        "SELECT (EXTRACT(EPOCH FROM (g.expires_at - g.created_at)) / 86400)::float8, \
                (EXTRACT(EPOCH FROM (t.expires_at - t.created_at)) / 86400)::float8 \
         FROM mcp_oauth_grants g JOIN mcp_oauth_refresh_tokens t ON t.mcp_oauth_grant_id = g.id \
         WHERE g.id = $1",
    )
    .bind(centaur_console_db::decode_oid("mog", &grant).unwrap())
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert!((cap_days - 30.0).abs() < 0.01, "{cap_days}");
    assert!((idle_days - 14.0).abs() < 0.01, "{idle_days}");

    // A spent code cannot be exchanged again.
    let response = token_request(
        &app,
        Some(&basic(&client_id, &secret)),
        &exchange_fields[..4],
    )
    .await;
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // Refresh with form client_secret rotates the token and keeps the grant.
    let response = token_request(
        &app,
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", first_refresh.as_str()),
            ("client_id", client_id.as_str()),
            ("client_secret", secret.as_str()),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let rotated = json_body(response).await;
    let second_refresh = rotated["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(second_refresh, first_refresh);
    assert_eq!(
        jwt_claims(rotated["access_token"].as_str().unwrap())["gid"],
        grant
    );

    // Presenting the rotated-away token again is a replay: the whole family,
    // including the token just issued, is revoked.
    let response = refresh(&app, &client_id, &secret, &first_refresh).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("replay".to_owned()), true)
    );
    let response = refresh(&app, &client_id, &secret, &second_refresh).await;
    assert_eq!(json_body(response).await["error"], "invalid_grant");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_concurrent_double_refresh_rotates_once_and_revokes_the_family() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let _env = OAuthEnv::new();
    let app = app(&fixture);
    let (client_id, secret, _) = register_client(&app, &fixture, &["sessions:read"]).await;
    let (user, _) = fixture.user("double-refresh", "active", false).await;
    let code = consent(&app, user, &client_id, "sessions:read").await;
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_owned();
    let grant = jwt_claims(tokens["access_token"].as_str().unwrap())["gid"]
        .as_str()
        .unwrap()
        .to_owned();

    let (first, second) = tokio::join!(
        refresh(&app, &client_id, &secret, &refresh_token),
        refresh(&app, &client_id, &secret, &refresh_token),
    );
    let statuses = [first.status(), second.status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::BAD_REQUEST)
            .count(),
        1,
        "{statuses:?}"
    );
    let winner = if first.status() == StatusCode::OK {
        first
    } else {
        second
    };
    let winner = json_body(winner).await;
    let (reason, revoked) = grant_state(&fixture.pool, &grant).await;
    assert!(revoked);
    assert_eq!(reason.as_deref(), Some("replay"));
    let response = refresh(
        &app,
        &client_id,
        &secret,
        winner["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(json_body(response).await["error"], "invalid_grant");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_rfc7009_revocation_and_internal_hosts() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let _env = OAuthEnv::new();
    let app = app(&fixture);
    let (client_id, secret, _) = register_client(&app, &fixture, &["sessions:read"]).await;
    let (other_id, other_secret, _) = register_client(&app, &fixture, &["sessions:read"]).await;
    let (user, _) = fixture.user("revoking", "active", false).await;

    let revoke = |host: &'static str, auth: Option<String>, fields: Vec<(&'static str, String)>| {
        let app = app.clone();
        async move {
            let mut headers: Vec<(&str, String)> = vec![
                ("host", host.to_owned()),
                (
                    "content-type",
                    "application/x-www-form-urlencoded".to_owned(),
                ),
            ];
            if let Some(auth) = auth {
                headers.push(("authorization", auth));
            }
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect();
            let fields: Vec<(&str, &str)> = fields
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect();
            send(
                &app,
                request(Method::POST, "/mcp/oauth/revoke", &headers, form(&fields)),
            )
            .await
        }
    };

    // Revoking a refresh token revokes its grant, from the internal host too.
    let code = consent(&app, user, &client_id, "sessions:read").await;
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    let grant = jwt_claims(tokens["access_token"].as_str().unwrap())["gid"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = revoke(
        INTERNAL_HOST,
        Some(basic(&client_id, &secret)),
        vec![
            (
                "token",
                tokens["refresh_token"].as_str().unwrap().to_owned(),
            ),
            ("token_type_hint", "refresh_token".to_owned()),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(json_body(response).await, json!({}));
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("client".to_owned()), true)
    );

    // An access token is revoked through its `gid`.
    let code = consent(&app, user, &client_id, "sessions:read").await;
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let grant = jwt_claims(&access)["gid"].as_str().unwrap().to_owned();
    // Another client cannot revoke it, and is told nothing.
    let response = revoke(
        CONSOLE_HOST,
        Some(basic(&other_id, &other_secret)),
        vec![("token", access.clone())],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(grant_state(&fixture.pool, &grant).await, (None, false));
    let response = revoke(
        CONSOLE_HOST,
        Some(basic(&client_id, &secret)),
        vec![("token", access.clone())],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("client".to_owned()), true)
    );

    // Unknown tokens are still 200; client authentication is not optional.
    let response = revoke(
        CONSOLE_HOST,
        Some(basic(&client_id, &secret)),
        vec![("token", "mcprt_unknown".to_owned())],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = revoke(
        CONSOLE_HOST,
        None,
        vec![
            ("token", "mcprt_unknown".to_owned()),
            ("client_id", client_id.clone()),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // The token endpoint answers on an internal host; the consent page does not.
    let response = token_request_on(
        &app,
        INTERNAL_HOST,
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", "mcprt_x"),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = send(
        &app,
        request(
            Method::GET,
            "/mcp/oauth/authorize",
            &[("host", INTERNAL_HOST)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_connected_apps_and_admin_client_lifecycle() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let _env = OAuthEnv::new();
    let app = app(&fixture);
    let (client_id, secret, created) =
        register_client(&app, &fixture, &["sessions:read", "sessions:write"]).await;
    assert_eq!(created["registration_source"], "admin");
    assert_eq!(created["token_endpoint_auth_method"], "client_secret_basic");
    assert!(
        created["client_secret"]
            .as_str()
            .unwrap()
            .starts_with("mcpcs_")
    );
    let (owner, _) = fixture.user("apps-owner", "active", false).await;
    let (stranger, _) = fixture.user("apps-stranger", "active", false).await;
    let admin_cookie = cookie_for(fixture.admin, SignInMethod::Sso);
    let code = consent(&app, owner, &client_id, "sessions:read sessions:write").await;
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    let grant = jwt_claims(tokens["access_token"].as_str().unwrap())["gid"]
        .as_str()
        .unwrap()
        .to_owned();

    let console = |method: Method, path: String, cookie: String, body: Option<Value>| {
        let app = app.clone();
        async move {
            let mut headers = vec![("cookie", cookie.as_str()), origin()];
            if body.is_some() {
                headers.push(("content-type", "application/json"));
            }
            send(
                &app,
                request(
                    method,
                    &format!("/api/v1/console{path}"),
                    &headers,
                    body.map(|body| Body::from(body.to_string()))
                        .unwrap_or_else(Body::empty),
                ),
            )
            .await
        }
    };
    let owner_cookie = cookie_for(owner, SignInMethod::Sso);
    let stranger_cookie = cookie_for(stranger, SignInMethod::Password);

    let listed = json_body(
        console(
            Method::GET,
            "/oauth_grants".to_owned(),
            owner_cookie.clone(),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(listed["meta"]["total"], 1);
    assert_eq!(listed["data"][0]["id"], grant);
    assert_eq!(listed["data"][0]["high_privilege"], true);
    assert_eq!(listed["data"][0]["client"]["id"], client_id);
    let listed = json_body(
        console(
            Method::GET,
            "/oauth_grants".to_owned(),
            stranger_cookie.clone(),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(listed["meta"]["total"], 0);

    // Only the owner revokes their grant; a stranger gets a 404, and a
    // non-admin cannot reach the admin routes.
    let response = console(
        Method::DELETE,
        format!("/oauth_grants/{grant}"),
        stranger_cookie.clone(),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    for path in [
        "/admin/oauth_grants".to_owned(),
        "/mcp_oauth_clients".to_owned(),
    ] {
        let response = console(Method::GET, path, stranger_cookie.clone(), None).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let response = console(
        Method::DELETE,
        format!("/oauth_grants/{grant}"),
        owner_cookie.clone(),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("user".to_owned()), true)
    );
    let response = refresh(
        &app,
        &client_id,
        &secret,
        tokens["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // The admin list filters by client and shows inactive grants on request.
    let listed = json_body(
        console(
            Method::GET,
            format!("/admin/oauth_grants?client={client_id}&include_inactive=true"),
            admin_cookie.clone(),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(listed["meta"]["total"], 1);
    assert_eq!(listed["data"][0]["revoked_reason"], "user");
    assert_eq!(listed["data"][0]["live"], false);

    // Editing redirect URIs revokes live grants.
    let code = consent(&app, owner, &client_id, "sessions:read").await;
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    let grant = jwt_claims(tokens["access_token"].as_str().unwrap())["gid"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = console(
        Method::PATCH,
        format!("/mcp_oauth_clients/{client_id}"),
        admin_cookie.clone(),
        Some(json!({ "data": { "redirect_uris": ["http://bridge.example.test/cb"] } })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = console(
        Method::PATCH,
        format!("/mcp_oauth_clients/{client_id}"),
        admin_cookie.clone(),
        Some(json!({ "data": { "redirect_uris": [REDIRECT_URI, "https://bridge.example.test/cb2"] } })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("redirect_uris_changed".to_owned()), true)
    );

    // Rotating the secret returns it once; the old one stops working.
    let response = console(
        Method::POST,
        format!("/mcp_oauth_clients/{client_id}/rotate_secret"),
        admin_cookie.clone(),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let rotated = json_body(response).await;
    let new_secret = rotated["data"]["client_secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(rotated["data"]["secret_rotated_at"].is_string());
    let shown = json_body(
        console(
            Method::GET,
            format!("/mcp_oauth_clients/{client_id}"),
            admin_cookie.clone(),
            None,
        )
        .await,
    )
    .await;
    assert!(shown["data"].get("client_secret").is_none());
    let code = consent(&app, owner, &client_id, "sessions:read").await;
    let response = token_request(
        &app,
        Some(&basic(&client_id, &secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let code = consent(&app, owner, &client_id, "sessions:read").await;
    let tokens = exchange(&app, &client_id, &new_secret, &code).await;
    let grant = jwt_claims(tokens["access_token"].as_str().unwrap())["gid"]
        .as_str()
        .unwrap()
        .to_owned();

    // Disabling the client revokes its grants and locks it out of the token
    // endpoint; enabling it does not bring grants back.
    let response = console(
        Method::POST,
        format!("/mcp_oauth_clients/{client_id}/disable"),
        admin_cookie.clone(),
        None,
    )
    .await;
    assert_eq!(json_body(response).await["data"]["disabled"], true);
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("client_disabled".to_owned()), true)
    );
    let response = refresh(
        &app,
        &client_id,
        &new_secret,
        tokens["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = console(
        Method::POST,
        format!("/mcp_oauth_clients/{client_id}/enable"),
        admin_cookie.clone(),
        None,
    )
    .await;
    assert_eq!(json_body(response).await["data"]["disabled"], false);
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("client_disabled".to_owned()), true)
    );

    // Disabling the user stamps their grants `account_disabled`.
    let code = consent(&app, owner, &client_id, "sessions:read").await;
    let tokens = exchange(&app, &client_id, &new_secret, &code).await;
    let grant = jwt_claims(tokens["access_token"].as_str().unwrap())["gid"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = console(
        Method::POST,
        format!("/users/{}/disable", oid("usr", owner)),
        admin_cookie.clone(),
        None,
    )
    .await;
    assert!(response.status().is_success(), "{}", response.status());
    assert_eq!(
        grant_state(&fixture.pool, &grant).await,
        (Some("account_disabled".to_owned()), true)
    );

    // Deleting removes the client and everything it held.
    let response = console(
        Method::DELETE,
        format!("/mcp_oauth_clients/{client_id}"),
        admin_cookie.clone(),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_grants WHERE mcp_oauth_client_id = $1")
            .bind(centaur_console_db::decode_oid("moc", &client_id).unwrap())
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
}

/// A backend that never runs a sandbox: these tests never start a turn.
struct InertBackend;

#[async_trait]
impl SandboxBackend for InertBackend {
    fn name(&self) -> &'static str {
        "inert"
    }
    async fn create(&self, _spec: SandboxSpec) -> SandboxResult<SandboxHandle> {
        Err(SandboxError::Unsupported {
            backend: "inert",
            operation: "create",
        })
    }
    async fn open_io(&self, _id: &SandboxId) -> SandboxResult<SandboxIo> {
        Err(SandboxError::Unsupported {
            backend: "inert",
            operation: "open_io",
        })
    }
    async fn status(&self, _id: &SandboxId) -> SandboxResult<SandboxStatus> {
        Ok(SandboxStatus::Running)
    }
    async fn observe(&self, id: &SandboxId) -> SandboxResult<ObservedSandbox> {
        Ok(ObservedSandbox::new(
            id.clone(),
            "inert",
            SandboxStatus::Running,
        ))
    }
    async fn list_observed(&self) -> SandboxResult<Vec<ObservedSandbox>> {
        Ok(Vec::new())
    }
    async fn stop(&self, _id: &SandboxId) -> SandboxResult<()> {
        Ok(())
    }
    async fn pause(&self, _id: &SandboxId) -> SandboxResult<()> {
        Ok(())
    }
    async fn resume(&self, _id: &SandboxId) -> SandboxResult<()> {
        Ok(())
    }
}

struct AcceptingRegistrar;

#[async_trait]
impl SessionPrincipalRegistrar for AcceptingRegistrar {
    async fn register_session(
        &self,
        _thread_key: &str,
        _metadata: Option<&Value>,
        _create_if_missing: bool,
    ) -> Result<Principal, IronControlError> {
        Err(IronControlError::NotFound {
            resource: "test principal",
            ident: "derived".to_owned(),
        })
    }
    async fn register_requester(
        &self,
        _thread_key: &str,
        _metadata: Option<&Value>,
        _create_if_missing: bool,
    ) -> Result<Option<Principal>, IronControlError> {
        Ok(None)
    }
    async fn get_principal(&self, principal: &str) -> Result<Principal, IronControlError> {
        Ok(Principal {
            id: principal.to_owned(),
            foreign_id: None,
            name: "Test".to_owned(),
            labels: Default::default(),
            sandbox_observability_enabled: true,
        })
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_user_tokens_reach_only_their_own_owned_sessions() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let Ok(session_url) = env::var("SESSION_SQLX_TEST_DATABASE_URL") else {
        eprintln!("skipping: set SESSION_SQLX_TEST_DATABASE_URL for the session tables");
        return;
    };
    let mut env = OAuthEnv::new();
    let store = PgSessionStore::connect(&session_url)
        .await
        .expect("connect session db");
    store
        .run_migrations(centaur_session_sqlx::TextSearchBackend::Postgres)
        .await
        .expect("migrate session db");
    let state = AppState::ready_with_pool(
        SessionRuntime::new(
            store.clone(),
            SandboxRuntime::backend(Arc::new(InertBackend), SandboxSpec::new("inert")),
            AcceptingRegistrar,
        ),
        None,
        Some(store.pool().clone()),
        ApiAuthConfig::testing("test-secret"),
    )
    .with_console_db(fixture.pool.clone())
    .with_console_write_db(fixture.pool.clone())
    .with_console_session(session_config());
    let app = build_router_with_app_state(state);

    let (client_id, secret, _) =
        register_client(&app, &fixture, &["sessions:read", "sessions:write"]).await;
    let (owner, _) = fixture.user("session-owner", "active", false).await;
    let (other, _) = fixture.user("session-other", "active", false).await;
    let token_for = |user: i64, scope: &'static str| {
        let app = app.clone();
        let client_id = client_id.clone();
        let secret = secret.clone();
        async move {
            let code = consent(&app, user, &client_id, scope).await;
            exchange(&app, &client_id, &secret, &code).await
        }
    };
    let owner_tokens = token_for(owner, "sessions:read sessions:write").await;
    let owner_token = owner_tokens["access_token"].as_str().unwrap().to_owned();
    let owner_principal = jwt_claims(&owner_token)["principal_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other_token = token_for(other, "sessions:read sessions:write").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let other_principal = jwt_claims(&other_token)["principal_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let writer_token = token_for(owner, "sessions:write").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let reader_token = token_for(owner, "sessions:read").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let api = |method: Method, path: String, token: String, body: Option<Value>| {
        let app = app.clone();
        async move {
            let bearer = format!("Bearer {token}");
            let mut headers = vec![("host", INTERNAL_HOST), ("authorization", bearer.as_str())];
            if body.is_some() {
                headers.push(("content-type", "application/json"));
            }
            send(
                &app,
                request(
                    method,
                    &path,
                    &headers,
                    body.map(|body| Body::from(body.to_string()))
                        .unwrap_or_else(Body::empty),
                ),
            )
            .await
        }
    };
    let session_path = |key: &str| format!("/api/session/{}", urlencoding::encode(key));
    let create = json!({ "harness_type": "codex", "metadata": { "client": "bridge" } });

    // The owner creates a session in their own namespace; it is bound to
    // their principal and the metadata is nested under the token's identity.
    let key = format!("user:{owner_principal}:{}", fixture.unique);
    let response = api(
        Method::POST,
        session_path(&key),
        owner_token.clone(),
        Some(create.clone()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let created = json_body(response).await;
    assert_eq!(created["iron_control_principal"], owner_principal);
    let metadata: Value = sqlx::query_scalar("SELECT metadata FROM sessions WHERE thread_key = $1")
        .bind(&key)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(metadata["console_user_id"], oid("usr", owner));
    assert_eq!(metadata["oauth_client_id"], client_id);
    assert_eq!(metadata["user_metadata"]["client"], "bridge");

    let thread_key = ThreadKey::parse(key.clone()).unwrap();
    store
        .update_sandbox_id(&thread_key, Some("owned-sandbox"))
        .await
        .unwrap();
    let execution = store
        .create_execution(&thread_key, None, json!({}))
        .await
        .unwrap()
        .execution;
    store
        .complete_execution(&execution.execution_id)
        .await
        .unwrap();
    let response = api(
        Method::POST,
        format!("{}/pause", session_path(&key)),
        writer_token,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["paused"], true);
    assert_eq!(
        store
            .get_session(&thread_key)
            .await
            .unwrap()
            .sandbox_id
            .as_deref(),
        Some("owned-sandbox"),
    );

    for (method, suffix) in [
        (Method::GET, ""),
        (Method::HEAD, ""),
        (Method::POST, "/interrupt"),
        (Method::DELETE, "/sandbox"),
    ] {
        let body = (method == Method::POST).then(|| json!({}));
        let response = api(
            method.clone(),
            format!("{}{suffix}", session_path(&key)),
            owner_token.clone(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{method} {suffix}");
    }

    // Another user, another namespace, or a route outside the allowlist is
    // refused, whatever the token's scopes.
    for (method, path, token) in [
        (Method::GET, session_path(&key), other_token.clone()),
        (
            Method::POST,
            format!("{}/interrupt", session_path(&key)),
            other_token.clone(),
        ),
        (
            Method::GET,
            session_path(&format!("user:{other_principal}:{}", fixture.unique)),
            owner_token.clone(),
        ),
        (
            Method::GET,
            session_path("slack:C123:1.2"),
            owner_token.clone(),
        ),
        (
            Method::GET,
            session_path(&format!("api:{owner_principal}:x")),
            owner_token.clone(),
        ),
        (
            Method::POST,
            format!("{}/pause", session_path(&key)),
            other_token.clone(),
        ),
        (
            Method::POST,
            "/api/sandboxes/drain".to_owned(),
            owner_token.clone(),
        ),
        (
            Method::GET,
            "/api/workflows/runs".to_owned(),
            owner_token.clone(),
        ),
        (
            Method::GET,
            "/api/slack/bots".to_owned(),
            owner_token.clone(),
        ),
        (
            Method::POST,
            format!("{}/interrupt", session_path(&key)),
            reader_token.clone(),
        ),
        (
            Method::POST,
            format!("{}/pause", session_path(&key)),
            reader_token.clone(),
        ),
    ] {
        let body = (method == Method::POST).then(|| json!({}));
        let response = api(method.clone(), path.clone(), token, body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }

    // The body may not name a principal.
    let response = api(
        Method::POST,
        session_path(&format!("user:{owner_principal}:named-{}", fixture.unique)),
        owner_token.clone(),
        Some(json!({ "harness_type": "codex", "principal": other_principal })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A session in the owner's namespace that is unowned, or owned by someone
    // else, is refused even though the key prefix matches.
    for (label, bound) in [
        ("unowned", None),
        ("foreign", Some(other_principal.clone())),
    ] {
        let key =
            ThreadKey::parse(format!("user:{owner_principal}:{label}-{}", fixture.unique)).unwrap();
        store
            .create_or_get_session(
                &key,
                &HarnessType::Codex,
                None,
                json!({}),
                Default::default(),
            )
            .await
            .unwrap();
        sqlx::query("UPDATE sessions SET iron_control_principal = $2 WHERE thread_key = $1")
            .bind(key.as_str())
            .bind(bound.as_deref())
            .execute(store.pool())
            .await
            .unwrap();
        for (method, suffix, body) in [
            (Method::GET, "", None),
            (Method::POST, "", Some(create.clone())),
            (Method::POST, "/pause", None),
            (Method::DELETE, "/sandbox", None),
        ] {
            let response = api(
                method.clone(),
                format!("{}{suffix}", session_path(key.as_str())),
                owner_token.clone(),
                body,
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{label} {method}");
        }
    }

    // A token whose audience is the session resource but which is not one of
    // Console's is a 401, never a fallthrough to another credential.
    let forged = encode(
        &Header::new(Algorithm::HS256),
        &json!({
            "iss": "https://console.example.test", "aud": SESSION_RESOURCE,
            "sub": oid("usr", owner), "principal_id": owner_principal,
            "exp": 4_102_444_800i64, "scope": "sessions:read",
        }),
        &EncodingKey::from_secret(b"some-other-secret").unwrap(),
    )
    .unwrap();
    let response = api(Method::GET, session_path(&key), forged, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // An MCP token is not a session token.
    let mut mcp_claims = jwt_claims(&owner_token);
    mcp_claims["aud"] = json!(MCP_PUBLIC_URL);
    let mcp_token = encode(
        &Header::new(Algorithm::HS256),
        &mcp_claims,
        &EncodingKey::from_secret(JWT_SIGNING_SECRET.as_bytes()).unwrap(),
    )
    .unwrap();
    let response = api(Method::GET, session_path(&key), mcp_token, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let mut multi_audience = jwt_claims(&owner_token);
    multi_audience["aud"] = json!([SESSION_RESOURCE, MCP_PUBLIC_URL]);
    let multi_audience = encode(
        &Header::new(Algorithm::HS256),
        &multi_audience,
        &EncodingKey::from_secret(JWT_SIGNING_SECRET.as_bytes()).unwrap(),
    )
    .unwrap();
    let response = api(Method::GET, session_path(&key), multi_audience, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // The kill switch turns every session token off.
    env.set("CENTAUR_SESSION_OAUTH_ENABLED", Some("false"));
    let response = api(Method::GET, session_path(&key), owner_token.clone(), None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    env.set("CENTAUR_SESSION_OAUTH_ENABLED", Some("true"));

    // Revoking the grant ends the still-unexpired access token at once.
    let grant = jwt_claims(&owner_token)["gid"].as_str().unwrap().to_owned();
    let owner_cookie = cookie_for(owner, SignInMethod::Sso);
    let response = send(
        &app,
        request(
            Method::DELETE,
            &format!("/api/v1/console/oauth_grants/{grant}"),
            &[("cookie", owner_cookie.as_str()), origin()],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = api(Method::GET, session_path(&key), owner_token.clone(), None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // So does disabling the user, for a token from a different grant.
    let response = api(Method::GET, session_path(&key), reader_token.clone(), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(owner)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let response = api(Method::GET, session_path(&key), reader_token, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // The protected-resource metadata names the exact resource.
    let metadata = json_body(
        send(
            &app,
            request(
                Method::GET,
                "/.well-known/oauth-protected-resource/api/session",
                &[("host", INTERNAL_HOST)],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(metadata["resource"], SESSION_RESOURCE);
    assert_eq!(
        metadata["authorization_servers"],
        json!(["https://console.example.test"])
    );
}

/// Authorize-request fields with an explicit resource and optional scope.
fn authorize_fields_for<'a>(
    client_id: &'a str,
    scope: Option<&'a str>,
    resource: &'a str,
    challenge: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("state", "state-1"),
        ("resource", resource),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ];
    if let Some(scope) = scope {
        fields.push(("scope", scope));
    }
    fields
}

/// Posts an approving consent form and returns the redirect location.
async fn approve(app: &Router, user_id: i64, fields: &[(&str, &str)]) -> String {
    let mut fields = fields.to_vec();
    fields.push(("decision", "approve"));
    fields.push(("acknowledge_high_privilege", "yes"));
    let cookie = cookie_for(user_id, SignInMethod::Sso);
    let response = send(
        app,
        request(
            Method::POST,
            "/mcp/oauth/authorize",
            &[
                origin(),
                ("cookie", cookie.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&fields),
        ),
    )
    .await;
    location(&response)
}

/// An app with a session runtime over an inert sandbox backend.
async fn runtime_app(fixture: &Fixture, session_url: &str) -> (Router, PgSessionStore) {
    let store = PgSessionStore::connect(session_url)
        .await
        .expect("connect session db");
    store
        .run_migrations(centaur_session_sqlx::TextSearchBackend::Postgres)
        .await
        .expect("migrate session db");
    let state = AppState::ready_with_pool(
        SessionRuntime::new(
            store.clone(),
            SandboxRuntime::backend(Arc::new(InertBackend), SandboxSpec::new("inert")),
            AcceptingRegistrar,
        ),
        None,
        Some(store.pool().clone()),
        ApiAuthConfig::testing("test-secret"),
    )
    .with_console_db(fixture.pool.clone())
    .with_console_write_db(fixture.pool.clone())
    .with_console_session(session_config());
    (build_router_with_app_state(state), store)
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_a_session_only_client_can_never_obtain_mcp_tools() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let _env = OAuthEnv::new();
    let app = app(&fixture);
    let (client_id, secret, _) = register_client(&app, &fixture, &["sessions:read"]).await;
    let (user, _) = fixture.user("scope-escape", "active", false).await;
    let challenge = challenge();

    // Asking for mcp:tools, for either resource, alone or alongside a session
    // scope, is refused: it is not among the client's registered scopes.
    for (scope, resource) in [
        ("mcp:tools", MCP_PUBLIC_URL),
        ("mcp:tools", SESSION_RESOURCE),
        ("sessions:read mcp:tools", SESSION_RESOURCE),
        ("sessions:write", SESSION_RESOURCE),
    ] {
        let fields = authorize_fields_for(&client_id, Some(scope), resource, &challenge);
        let cookie = cookie_for(user, SignInMethod::Sso);
        let response = send(
            &app,
            request(
                Method::GET,
                &authorize_uri(&fields),
                &[("cookie", cookie.as_str())],
                Body::empty(),
            ),
        )
        .await;
        assert_eq!(
            query_param(&location(&response), "error").as_deref(),
            Some("invalid_scope"),
            "{scope} for {resource}"
        );
        let location = approve(&app, user, &fields).await;
        assert_eq!(
            query_param(&location, "error").as_deref(),
            Some("invalid_scope"),
            "{scope} for {resource}"
        );
        assert!(query_param(&location, "code").is_none());
    }

    // Omitting `scope` means the client's own scopes, never mcp:tools: for
    // the MCP resource that is a session request at the wrong resource.
    let fields = authorize_fields_for(&client_id, None, MCP_PUBLIC_URL, &challenge);
    let location = approve(&app, user, &fields).await;
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_target")
    );
    assert!(query_param(&location, "code").is_none());

    // For the session resource it yields exactly the registered scope.
    let fields = authorize_fields_for(&client_id, None, SESSION_RESOURCE, &challenge);
    let location = approve(&app, user, &fields).await;
    let code = query_param(&location, "code").expect("an authorization code");
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    assert_eq!(tokens["scope"], "sessions:read");
    let claims = jwt_claims(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["scope"], "sessions:read");
    assert_eq!(claims["aud"], SESSION_RESOURCE);
    // A session token is capped at 15 minutes and the session grant.
    let ttl = tokens["expires_in"].as_i64().unwrap();
    assert!((1..=900).contains(&ttl), "{ttl}");
    let scopes: Vec<Value> =
        sqlx::query_scalar("SELECT scopes FROM mcp_oauth_grants WHERE mcp_oauth_client_id = $1")
            .bind(centaur_console_db::decode_oid("moc", &client_id).unwrap())
            .fetch_all(&fixture.pool)
            .await
            .unwrap();
    assert_eq!(scopes, [json!(["sessions:read"])]);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_session_token_ttl_ignores_the_mcp_ttl_setting() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let mut env = OAuthEnv::new();
    let app = app(&fixture);
    let (client_id, secret, _) = register_client(&app, &fixture, &["sessions:read"]).await;
    let (user, _) = fixture.user("ttl-isolation", "active", false).await;
    // A malformed MCP TTL breaks only mcp:tools grants, never session ones.
    env.set("CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS", Some("3600s"));
    let code = consent(&app, user, &client_id, "sessions:read").await;
    let tokens = exchange(&app, &client_id, &secret, &code).await;
    assert_eq!(tokens["expires_in"], 900);
    let response = refresh(
        &app,
        &client_id,
        &secret,
        tokens["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    env.set(
        "CENTAUR_SESSION_OAUTH_ACCESS_TOKEN_TTL_SECONDS",
        Some("120"),
    );
    let code = consent(&app, user, &client_id, "sessions:read").await;
    assert_eq!(
        exchange(&app, &client_id, &secret, &code).await["expires_in"],
        120
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_revoking_a_grant_blocks_its_mcp_access_token_at_once() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let _env = OAuthEnv::new();
    let app = app(&fixture);
    let response = send(
        &app,
        request(
            Method::POST,
            "/mcp/oauth/register",
            &[("content-type", "application/json")],
            Body::from(json!({ "redirect_uris": [REDIRECT_URI] }).to_string()),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let client_id = json_body(response).await["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (user, _) = fixture.user("mcp-revoke", "active", false).await;
    let challenge = challenge();
    let fields = authorize_fields_for(&client_id, Some("mcp:tools"), MCP_PUBLIC_URL, &challenge);
    let location = approve(&app, user, &fields).await;
    let code = query_param(&location, "code").expect("an authorization code");
    let response = token_request(
        &app,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens = json_body(response).await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let claims = jwt_claims(&access);
    assert!(claims["gid"].as_str().unwrap().starts_with("mog_"));
    assert_eq!(claims["aud"], MCP_PUBLIC_URL);

    let ping = |token: String| {
        let app = app.clone();
        async move {
            let bearer = format!("Bearer {token}");
            send(
                &app,
                request(
                    Method::POST,
                    "/mcp",
                    &[
                        ("host", INTERNAL_HOST),
                        ("authorization", bearer.as_str()),
                        ("content-type", "application/json"),
                    ],
                    Body::from(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string()),
                ),
            )
            .await
            .status()
        }
    };
    assert_eq!(ping(access.clone()).await, StatusCode::OK);

    // A token issued before grants existed carries no `gid` and keeps
    // working on its signature and expiry alone.
    let mut legacy = claims.clone();
    legacy.as_object_mut().unwrap().remove("gid");
    let sign = |claims: &Value| {
        encode(
            &Header::new(Algorithm::HS256),
            claims,
            &EncodingKey::from_secret(JWT_SIGNING_SECRET.as_bytes()).unwrap(),
        )
        .unwrap()
    };
    let legacy = sign(&legacy);
    assert_eq!(ping(legacy.clone()).await, StatusCode::OK);
    // A token naming a grant that does not exist, or a malformed one, is not
    // admitted.
    let mut unknown = claims.clone();
    unknown["gid"] = json!(oid("mog", i64::MAX / 2));
    assert_eq!(ping(sign(&unknown)).await, StatusCode::UNAUTHORIZED);
    let mut malformed = claims.clone();
    malformed["gid"] = json!("mog_");
    assert_eq!(ping(sign(&malformed)).await, StatusCode::UNAUTHORIZED);

    // RFC 7009 revocation of the access token blocks it immediately, long
    // before its `exp`.
    let response = send(
        &app,
        request(
            Method::POST,
            "/mcp/oauth/revoke",
            &[("content-type", "application/x-www-form-urlencoded")],
            form(&[("client_id", &client_id), ("token", &access)]),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(ping(access.clone()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(ping(legacy).await, StatusCode::OK);

    // So does disabling the user, for another grant's token.
    let location = approve(&app, user, &fields).await;
    let code = query_param(&location, "code").unwrap();
    let response = token_request(
        &app,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    let second = json_body(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(ping(second.clone()).await, StatusCode::OK);
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(user)
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(ping(second).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn session_oauth_db_revocation_ends_the_grants_turns_and_user_turns_are_capped() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let Ok(session_url) = env::var("SESSION_SQLX_TEST_DATABASE_URL") else {
        eprintln!("skipping: set SESSION_SQLX_TEST_DATABASE_URL for the session tables");
        return;
    };
    let _env = OAuthEnv::new();
    let (app, store) = runtime_app(&fixture, &session_url).await;
    let (client_id, secret, _) =
        register_client(&app, &fixture, &["sessions:read", "sessions:write"]).await;
    let (owner, _) = fixture.user("turn-owner", "active", false).await;
    let issue = || {
        let app = app.clone();
        let client_id = client_id.clone();
        let secret = secret.clone();
        async move {
            let code = consent(&app, owner, &client_id, "sessions:read sessions:write").await;
            exchange(&app, &client_id, &secret, &code).await["access_token"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let revoked_token = issue().await;
    let kept_token = issue().await;
    let revoked_grant = jwt_claims(&revoked_token)["gid"]
        .as_str()
        .unwrap()
        .to_owned();
    let kept_grant = jwt_claims(&kept_token)["gid"].as_str().unwrap().to_owned();
    let principal = jwt_claims(&revoked_token)["principal_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let api = |method: Method, path: String, token: String, body: Value| {
        let app = app.clone();
        async move {
            let bearer = format!("Bearer {token}");
            send(
                &app,
                request(
                    method,
                    &path,
                    &[
                        ("host", INTERNAL_HOST),
                        ("authorization", bearer.as_str()),
                        ("content-type", "application/json"),
                    ],
                    Body::from(body.to_string()),
                ),
            )
            .await
        }
    };
    let session_path = |key: &str| format!("/api/session/{}", urlencoding::encode(key));

    // Two sessions, each with a turn in flight under a different grant.
    let mut turns = Vec::new();
    for (label, token, grant) in [
        ("revoked", &revoked_token, &revoked_grant),
        ("kept", &kept_token, &kept_grant),
    ] {
        let key = format!("user:{principal}:{label}-{}", fixture.unique);
        let response = api(
            Method::POST,
            session_path(&key),
            token.clone(),
            json!({ "harness_type": "codex" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let thread_key = ThreadKey::parse(key.clone()).unwrap();
        let execution = store
            .create_execution(
                &thread_key,
                None,
                json!({ "oauth_grant_id": grant, "console_user_id": oid("usr", owner) }),
            )
            .await
            .unwrap()
            .execution;
        sqlx::query("UPDATE sessions SET sandbox_id = $2 WHERE thread_key = $1")
            .bind(&key)
            .bind(format!("sbx-{label}-{}", fixture.unique))
            .execute(store.pool())
            .await
            .unwrap();
        turns.push((key, execution.execution_id));
    }
    let execution_status = |execution_id: String| {
        let pool = store.pool().clone();
        async move {
            sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT status, error FROM session_executions WHERE execution_id = $1",
            )
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let sandbox = |key: String| {
        let pool = store.pool().clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT sandbox_id FROM sessions WHERE thread_key = $1",
            )
            .bind(key)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // The client revokes one grant at the RFC 7009 endpoint: that grant's
    // turn fails at once and its sandbox is released; the other grant's turn
    // is untouched.
    let response = send(
        &app,
        request(
            Method::POST,
            "/mcp/oauth/revoke",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("authorization", &basic(&client_id, &secret)),
            ],
            form(&[("token", &revoked_token)]),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let (revoked_key, revoked_execution) = turns[0].clone();
    let (kept_key, kept_execution) = turns[1].clone();
    let (status, error) = execution_status(revoked_execution.clone()).await;
    assert_eq!(status, "failed");
    assert!(error.unwrap().contains("revoked"));
    assert_eq!(sandbox(revoked_key.clone()).await, None);
    let failed: Value = sqlx::query_scalar(
        "SELECT payload FROM session_events WHERE thread_key = $1 \
         AND event_type = 'session.execution_failed'",
    )
    .bind(&revoked_key)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(failed["reason"], "access_revoked");
    assert_eq!(failed["execution_id"], revoked_execution);
    assert_eq!(execution_status(kept_execution.clone()).await.0, "queued");
    assert!(sandbox(kept_key.clone()).await.is_some());

    // Disabling the client ends the other grant's turn too.
    let admin_cookie = cookie_for(fixture.admin, SignInMethod::Sso);
    let response = send(
        &app,
        request(
            Method::POST,
            &format!("/api/v1/console/mcp_oauth_clients/{client_id}/disable"),
            &[origin(), ("cookie", admin_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(execution_status(kept_execution).await.0, "failed");
    assert_eq!(sandbox(kept_key).await, None);

    // A user's turn never runs longer than the cap, however long it asks for.
    let response = send(
        &app,
        request(
            Method::POST,
            &format!("/api/v1/console/mcp_oauth_clients/{client_id}/enable"),
            &[origin(), ("cookie", admin_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let token = issue().await;
    for (requested, idempotency_key) in [
        (json!(36_000_000_u64), "too-long"),
        (Value::Null, "unspecified"),
    ] {
        // One session per turn: a thread runs one turn at a time.
        let key = format!("user:{principal}:{idempotency_key}-{}", fixture.unique);
        let response = api(
            Method::POST,
            session_path(&key),
            token.clone(),
            json!({ "harness_type": "codex" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = api(
            Method::POST,
            format!("{}/execute", session_path(&key)),
            token.clone(),
            json!({
                "idempotency_key": idempotency_key,
                "input_lines": [r#"{"type":"user","text":"hi"}"#],
                "max_duration_ms": requested,
            }),
        )
        .await;
        let status = response.status();
        let body = json_body(response).await;
        assert_eq!(status, StatusCode::OK, "{requested}: {body}");
        let execution_id = body["execution_id"].as_str().unwrap().to_owned();
        let metadata: Value =
            sqlx::query_scalar("SELECT metadata FROM session_executions WHERE execution_id = $1")
                .bind(&execution_id)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(metadata["max_duration_ms"], 3_600_000, "{requested}");
        assert_eq!(
            metadata["oauth_grant_id"],
            jwt_claims(&token)["gid"],
            "{requested}"
        );
    }
}
