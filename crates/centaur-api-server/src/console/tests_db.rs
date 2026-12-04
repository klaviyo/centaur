//! Database-backed tests for the Console foundation.
//!
//! Every test needs `CONSOLE_DB_TEST_DATABASE_URL` pointing at a database
//! prepared with Console's schema. Tests insert uniquely named rows and share
//! one database, so they can run in parallel. Without the variable they skip
//! locally and fail in CI, matching the rest of the Console database tests.

use std::env;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::Response,
};
use bcrypt::{DEFAULT_COST, hash};
use centaur_console_db::oid;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

use crate::{
    ApiAuthConfig, AppState, build_router_with_app_state,
    console::{
        bearer_router,
        guard::GuardedRoutes,
        sandbox::{SandboxJwtConfig, test_sandbox_routes},
    },
    console_session::ConsoleSessionConfig,
};

const SESSION_SECRET: &str =
    "test-only-console-session-secret-0000000000000000000000000000000000000000000000000000";
const CONSOLE_HOST: &str = "console.example.test";
const JWT_SECRET: &str = "test-only-sandbox-jwt-secret";
const PASSWORD: &str = "fake-test-password";

/// The shared Console database pool, or `None` when the test should skip.
/// `areas/oauth/tests_db.rs` and the other Console `tests_db` modules use it.
pub(crate) async fn test_pool() -> Option<PgPool> {
    let Ok(url) = env::var("CONSOLE_DB_TEST_DATABASE_URL") else {
        assert!(
            env::var_os("CI").is_none(),
            "CONSOLE_DB_TEST_DATABASE_URL must be set in CI"
        );
        eprintln!("skipping: set CONSOLE_DB_TEST_DATABASE_URL to a database with Console's schema");
        return None;
    };
    Some(
        PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .expect("connect to the test database"),
    )
}

fn unique() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).expect("operating system randomness");
    hex::encode(bytes)
}

struct Fixture {
    pool: PgPool,
    unique: String,
    admin: i64,
    admin_email: String,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let pool = test_pool().await?;
        let unique = unique();
        let admin_email = format!("admin-{unique}@example.com");
        let admin = insert_user(
            &pool,
            &admin_email,
            "active",
            true,
            Some(hash(PASSWORD, DEFAULT_COST).unwrap().as_str()),
        )
        .await;
        Some(Self {
            pool,
            unique,
            admin,
            admin_email,
        })
    }

    fn name(&self, label: &str) -> String {
        format!("{label}-{}", self.unique)
    }

    async fn user(&self, label: &str, status: &str, admin: bool) -> (i64, String) {
        let email = format!("{}-{}@example.com", self.name(label), self.unique);
        let id = insert_user(&self.pool, &email, status, admin, None).await;
        (id, email)
    }

    async fn api_key(&self, user_id: i64, token: &str, deleted: bool) -> String {
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        sqlx::query(
            "INSERT INTO api_keys (name, token_hash, user_id, deleted_at, created_at, updated_at) \
             VALUES ($1, $2, $3, CASE WHEN $4 THEN now() ELSE NULL END, now(), now())",
        )
        .bind(self.name("key"))
        .bind(&token_hash)
        .bind(user_id)
        .bind(deleted)
        .execute(&self.pool)
        .await
        .unwrap();
        token_hash
    }

    async fn principal(&self, kind: &str, team_id: Option<&str>, console_user_id: i64) -> i64 {
        sqlx::query_scalar(
            "INSERT INTO principals \
                (foreign_id, name, kind, labels, slack_user_id, slack_team_id, console_user_id, \
                 created_by_id, created_at, updated_at) \
             VALUES ($1, 'Example', $2, '{}', 'U12345678', $3, $4, $5, now(), now()) \
             RETURNING id",
        )
        .bind(format!("{}-{kind}", self.name("principal")))
        .bind(kind)
        .bind(team_id)
        .bind(console_user_id)
        .bind(self.admin)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn proxy(&self, principal_id: i64) -> (i64, String) {
        let name = self.name("sandbox");
        let id = sqlx::query_scalar(
            "INSERT INTO proxies \
                (name, bearer_token_hash, principal_id, principal_assigned_at, created_at, updated_at) \
             VALUES ($1, $2, $3, now(), now(), now()) RETURNING id",
        )
        .bind(&name)
        .bind(hex::encode(Sha256::digest(name.as_bytes())))
        .bind(principal_id)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        (id, name)
    }
}

async fn insert_user(
    pool: &PgPool,
    email: &str,
    status: &str,
    admin: bool,
    password_digest: Option<&str>,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO users (email, admin, status, password_digest, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, now(), now()) RETURNING id",
    )
    .bind(email)
    .bind(admin)
    .bind(status)
    .bind(password_digest)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn app(fixture: &Fixture) -> Router {
    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap(),
        );
    build_router_with_app_state(state)
}

fn request(method: Method, uri: &str, headers: &[(&str, &str)], body: Body) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        request = request.header(header::HOST, CONSOLE_HOST);
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(body).unwrap()
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn send_console_roles(app: &Router, auth: &str) -> Response {
    send(
        app,
        request(
            Method::GET,
            "/api/v1/console/roles",
            &[("authorization", auth)],
            Body::empty(),
        ),
    )
    .await
}

fn cookie(response: &Response) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("_centaur_console_session="))
        .map(|value| value.split(';').next().unwrap().to_owned())
}

fn origin() -> (&'static str, &'static str) {
    ("origin", "https://console.example.test")
}

async fn json_body(response: Response) -> Value {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert!(!bytes.is_empty(), "expected a body, status was {status}");
    serde_json::from_slice(&bytes).unwrap()
}

async fn login(app: &Router, email: &str, password: &str) -> Response {
    let response = send(app, request(Method::GET, "/login", &[], Body::empty())).await;
    assert_eq!(response.status(), StatusCode::OK);
    let login_cookie = cookie(&response).expect("login sets a session cookie");
    send(
        app,
        request(
            Method::POST,
            "/login",
            &[
                origin(),
                ("cookie", login_cookie.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&[("email", email), ("password", password)]),
        ),
    )
    .await
}

fn form(fields: &[(&str, &str)]) -> Body {
    Body::from(
        fields
            .iter()
            .map(|(name, value)| {
                format!(
                    "{}={}",
                    urlencoding::encode(name),
                    urlencoding::encode(value)
                )
            })
            .collect::<Vec<_>>()
            .join("&"),
    )
}

#[tokio::test]
async fn console_session_db_login_me_origin_write_and_logout() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = app(&fixture);

    let response = send(&app, request(Method::GET, "/login", &[], Body::empty())).await;
    assert_eq!(response.status(), StatusCode::OK);
    let login_cookie = cookie(&response).expect("login sets a session cookie");
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        !html.contains("authenticity_token"),
        "forms no longer carry a CSRF token"
    );

    // Logout keeps the login gate: a signed-out browser is sent back to the
    // form instead of getting an origin rejection. Logout is `POST /logout`;
    // there is no `_method` override.
    let response = send(&app, request(Method::POST, "/logout", &[], Body::empty())).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/login");

    // HTML forms answer a missing or cross-site Origin with a 422 page.
    let response = send(
        &app,
        request(
            Method::POST,
            "/login",
            &[
                ("cookie", login_cookie.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&[
                ("email", fixture.admin_email.as_str()),
                ("password", PASSWORD),
            ]),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let mut cross_origin = request(
        Method::POST,
        "/login",
        &[
            ("cookie", login_cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        form(&[
            ("email", fixture.admin_email.as_str()),
            ("password", PASSWORD),
        ]),
    );
    cross_origin
        .headers_mut()
        .insert(header::ORIGIN, "https://evil.example.test".parse().unwrap());
    let response = send(&app, cross_origin).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let response = send(
        &app,
        request(
            Method::POST,
            "/login",
            &[
                origin(),
                ("cookie", login_cookie.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            form(&[
                ("email", fixture.admin_email.as_str()),
                ("password", PASSWORD),
            ]),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "/console/principals"
    );
    let signed_in_cookie = cookie(&response).expect("sign-in rotates the session cookie");
    assert_ne!(signed_in_cookie, login_cookie);

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("cookie", signed_in_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let me_cookie = cookie(&response).unwrap_or_else(|| signed_in_cookie.clone());
    let me = json_body(response).await;
    assert_eq!(me["data"]["user"]["email"], fixture.admin_email);
    assert_eq!(me["data"]["user"]["admin"], true);
    assert_eq!(me["data"]["auth_method"], "session");
    assert!(
        me["data"].get("flash").is_none(),
        "the session API has no flash field"
    );
    assert!(
        me["data"].get("csrf_token").is_none(),
        "/me no longer exposes a CSRF token"
    );

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("cookie", me_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    let second_me = json_body(response).await;
    assert!(second_me["data"].get("flash").is_none());

    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/console/probe/admin-write",
            &[origin(), ("cookie", me_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/console/probe/admin-write",
            &[("cookie", me_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "csrf"
    );

    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/console/probe/admin-write",
            &[
                ("cookie", me_cookie.as_str()),
                ("origin", "https://evil.example.test"),
            ],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = send(
        &app,
        request(
            Method::DELETE,
            "/api/v1/console/session",
            &[origin(), ("cookie", me_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let cleared = cookie(&response).expect("logout resets the session cookie");

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("cookie", cleared.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn console_session_db_disabled_and_pending_accounts_are_denied_with_console_bodies() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = app(&fixture);
    let password_digest = hash(PASSWORD, DEFAULT_COST).unwrap();
    let disabled_email = format!("disabled-{}@example.com", fixture.unique);
    insert_user(
        &fixture.pool,
        &disabled_email,
        "disabled",
        false,
        Some(&password_digest),
    )
    .await;
    let pending_email = format!("pending-{}@example.com", fixture.unique);
    insert_user(
        &fixture.pool,
        &pending_email,
        "pending",
        false,
        Some(&password_digest),
    )
    .await;

    let response = login(&app, &disabled_email, PASSWORD).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Your account is disabled."));

    let response = login(&app, &pending_email, PASSWORD).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "/pending"
    );
    let pending_cookie = cookie(&response).unwrap();

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("cookie", pending_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let me = json_body(response).await;
    assert_eq!(me["data"]["user"]["status"], "pending");
    assert_eq!(me["data"]["user"]["admin"], false);

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/probe/admin",
            &[("cookie", pending_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "account_pending"
    );

    let response = send(
        &app,
        request(
            Method::GET,
            "/pending",
            &[("cookie", pending_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains(&pending_email));
    assert!(html.contains("is pending approval by an administrator."));
    let response = send(
        &app,
        request(
            Method::POST,
            "/logout",
            &[
                origin(),
                ("cookie", pending_cookie.as_str()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/login");
    assert!(
        cookie(&response).is_some(),
        "logout clears the session cookie"
    );

    // A valid cookie is re-checked against the database on every request. Move
    // the signed-in admin to disabled and the guard must clear the session.
    let response = login(&app, &fixture.admin_email, PASSWORD).await;
    let admin_cookie = cookie(&response).unwrap();
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(fixture.admin)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("cookie", admin_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let cleared_cookie = cookie(&response).expect("a disabled account clears the session cookie");
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "account_disabled"
    );
    let response = send(
        &app,
        request(
            Method::GET,
            "/login",
            &[("cookie", cleared_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("role=\"alert\""));
    assert!(!html.contains("Your account is disabled."));
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1")
        .bind(fixture.admin)
        .execute(&fixture.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn console_session_db_bearer_key_requires_active_admin_owner() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone());
    let app = Router::new()
        .nest("/api/v1", bearer_router(state.clone()))
        .with_state(state);

    let token = format!("fake-api-key-{}", fixture.unique);
    fixture.api_key(fixture.admin, &token, false).await;
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/probe/bearer/admin",
            &[("authorization", &format!("Bearer {token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["user_id"], fixture.admin);

    let (non_admin, _) = fixture.user("non-admin", "active", false).await;
    let non_admin_token = format!("fake-api-key-non-admin-{}", fixture.unique);
    fixture.api_key(non_admin, &non_admin_token, false).await;
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/probe/bearer/admin",
            &[("authorization", &format!("Bearer {non_admin_token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["message"],
        "API key owner is not an admin"
    );

    let (inactive, _) = fixture.user("inactive", "disabled", true).await;
    let inactive_token = format!("fake-api-key-inactive-{}", fixture.unique);
    fixture.api_key(inactive, &inactive_token, false).await;
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/probe/bearer/admin",
            &[("authorization", &format!("Bearer {inactive_token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(response).await["error"]["message"],
        "invalid or missing API key"
    );

    let deleted_token = format!("fake-api-key-deleted-{}", fixture.unique);
    fixture.api_key(fixture.admin, &deleted_token, true).await;
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/probe/bearer/admin",
            &[("authorization", &format!("Bearer {deleted_token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn console_session_db_bearer_api_keys_list_show_revoke() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone());
    let app = Router::new()
        .nest("/api/v1", bearer_router(state.clone()))
        .with_state(state);

    let auth_token = format!("fake-api-key-owner-{}", fixture.unique);
    let auth_hash = fixture.api_key(fixture.admin, &auth_token, false).await;
    let auth = ("authorization", format!("Bearer {auth_token}"));
    let auth_header = [(auth.0, auth.1.as_str())];

    // Create: the response carries the one-time token and the Console payload.
    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/api_keys",
            &[auth_header[0], ("content-type", "application/json")],
            Body::from(json!({"data": {"name": fixture.name("created")}}).to_string()),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = json_body(response).await;
    let created_id = created["data"]["id"].as_str().unwrap().to_owned();
    assert!(created_id.starts_with("ak_"));
    assert!(
        created["data"]["token"]
            .as_str()
            .unwrap()
            .starts_with("iak_")
    );
    assert_eq!(created["data"]["name"], fixture.name("created"));

    // A blank name is the shared FieldErrors 422 envelope.
    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/api_keys",
            &[auth_header[0], ("content-type", "application/json")],
            Body::from(json!({"data": {"name": "  "}}).to_string()),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = json_body(response).await;
    assert_eq!(body["error"]["message"], "validation failed");
    assert!(
        body["error"]["details"]["name"]
            .as_array()
            .is_some_and(|messages| !messages.is_empty()),
        "{body}"
    );

    // The list goes through the shared count/page queries and page meta.
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/api_keys?limit=1&page=1",
            &auth_header,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    assert_eq!(body["meta"]["limit"], 1);
    assert_eq!(body["meta"]["page"], 1);
    assert!(body["meta"]["total"].as_i64().unwrap() >= 2);
    assert!(body["meta"]["total_pages"].as_i64().unwrap() >= 2);

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/api_keys?page=2&limit=1",
            &auth_header,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await["data"].as_array().unwrap().len(),
        1
    );

    // Show by oid, and another owner's key stays not found.
    let response = send(
        &app,
        request(
            Method::GET,
            &format!("/api/v1/api_keys/{created_id}"),
            &auth_header,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let shown = json_body(response).await;
    for field in ["id", "name", "created_at", "updated_at"] {
        assert_eq!(shown["data"][field], created["data"][field], "{field}");
    }
    assert!(shown["data"]["token"].is_null());

    let (other, _) = fixture.user("other-owner", "active", true).await;
    let other_hash = fixture
        .api_key(other, &format!("other-{}", fixture.unique), false)
        .await;
    let other_id: i64 = sqlx::query_scalar("SELECT id FROM api_keys WHERE token_hash = $1")
        .bind(&other_hash)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    let response = send(
        &app,
        request(
            Method::GET,
            &format!("/api/v1/api_keys/{}", oid("ak", other_id)),
            &auth_header,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        json_body(response).await["error"]["message"],
        "ApiKey not found"
    );

    // The key this request authenticated with cannot revoke itself.
    let auth_id: i64 = sqlx::query_scalar("SELECT id FROM api_keys WHERE token_hash = $1")
        .bind(&auth_hash)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    let response = send(
        &app,
        request(
            Method::DELETE,
            &format!("/api/v1/api_keys/{}", oid("ak", auth_id)),
            &auth_header,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Revoking soft-deletes: the payload's updated_at keeps its value.
    let response = send(
        &app,
        request(
            Method::DELETE,
            &format!("/api/v1/api_keys/{created_id}"),
            &auth_header,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let created_row: (i64, Option<time::PrimitiveDateTime>, bool) = sqlx::query_as(
        "SELECT id, deleted_at, updated_at = created_at FROM api_keys WHERE token_hash = $1",
    )
    .bind(
        created["data"]["token"]
            .as_str()
            .map(|token| hex::encode(Sha256::digest(token.as_bytes()))),
    )
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert!(created_row.1.is_some());
    assert!(created_row.2, "a soft delete leaves updated_at alone");

    let response = send(
        &app,
        request(
            Method::GET,
            &format!("/api/v1/api_keys/{created_id}"),
            &auth_header,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

fn sandbox_token(secret: &str, claims: &Value) -> String {
    encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn sandbox_claims(proxy_id: &str, sandbox_id: &str, principal_id: &str, now: i64) -> Value {
    json!({
        "iss": crate::auth::SANDBOX_TOKEN_ISSUER,
        "aud": crate::auth::SANDBOX_TOKEN_AUDIENCE,
        "sub": principal_id,
        "iat": now,
        "exp": now + 3600,
        "sandbox_id": sandbox_id,
        "proxy_id": proxy_id,
        "capabilities": [
            "sessions.read",
            "workflows.read",
            "workflows.write",
            "sandbox.permissions",
            "sandbox.skills",
            "sandbox.tasks",
            "sandbox.oauth_apps",
            "console.delegate",
        ],
        "slack": {"upload_channels": [], "download_channels": [], "history_channels": []},
        "console_delegate": true,
    })
}

#[tokio::test]
async fn console_session_db_admin_manages_own_api_keys_from_a_session() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = app(&fixture);
    let response = login(&app, &fixture.admin_email, PASSWORD).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let session = cookie(&response).expect("signed-in session");
    let session_header = ("cookie", session.as_str());

    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/console/api_keys",
            &[
                origin(),
                session_header,
                ("content-type", "application/json"),
            ],
            Body::from(r#"{"data":{"name":"laptop"}}"#),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let created = json_body(response).await;
    let token = created["data"]["token"].as_str().unwrap().to_owned();
    let id = created["data"]["id"].as_str().unwrap().to_owned();
    assert!(token.starts_with("iak_"));

    // The new key authenticates the bearer API as its owner.
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/api_keys",
            &[("authorization", &format!("Bearer {token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/api_keys",
            &[session_header],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let listed = json_body(response).await;
    let keys = listed["data"].as_array().unwrap();
    assert!(keys.iter().any(|key| key["id"] == id.as_str()));
    assert!(keys.iter().all(|key| key.get("token").is_none()));

    let response = send(
        &app,
        request(
            Method::DELETE,
            &format!("/api/v1/console/api_keys/{id}"),
            &[origin(), session_header],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/api_keys",
            &[("authorization", &format!("Bearer {token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn console_session_db_sandbox_token_checks_proxy_binding_and_admin() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let principal = fixture
        .principal("slack_dm", Some("T-console-home"), fixture.admin)
        .await;
    let (proxy_id, sandbox_name) = fixture.proxy(principal).await;
    sqlx::query(
        "INSERT INTO slack_bot_channels \
            (team_id, channel_id, name, bot_user_id, created_at, updated_at) \
         VALUES ('T-console-home', $1, 'general', 'U-bot', now(), now())",
    )
    .bind(fixture.name("channel"))
    .execute(&fixture.pool)
    .await
    .unwrap();

    let sandbox_jwt = SandboxJwtConfig::new(
        JWT_SECRET,
        crate::auth::SANDBOX_TOKEN_AUDIENCE,
        crate::auth::SANDBOX_TOKEN_ISSUER,
    )
    .unwrap();
    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap()
            .with_sandbox_jwt(sandbox_jwt),
        );
    let app = Router::new()
        .nest(
            "/api/v1/sandbox",
            test_sandbox_routes(GuardedRoutes::new(state.clone())).into_router(),
        )
        .with_state(state);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let proxy_oid = oid("prx", proxy_id);
    let principal_oid = oid("prn", principal);

    let token = sandbox_token(
        JWT_SECRET,
        &sandbox_claims(&proxy_oid, &sandbox_name, &principal_oid, now),
    );
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/sandbox/probe/sandbox",
            &[("authorization", &format!("Bearer {token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["sandbox_id"], sandbox_name);

    let wrong_principal = sandbox_claims(
        &proxy_oid,
        &sandbox_name,
        &oid("prn", principal + 1_000_000),
        now,
    );
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/sandbox/probe/sandbox",
            &[(
                "authorization",
                &format!("Bearer {}", sandbox_token(JWT_SECRET, &wrong_principal)),
            )],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(response).await["error"]["message"],
        "invalid sandbox token"
    );

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/sandbox/probe/sandbox",
            &[],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(response).await["error"]["message"],
        "invalid or missing sandbox token"
    );

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/sandbox/probe/sandbox",
            &[("authorization", "Bearer not-a-jwt")],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(response).await["error"]["message"],
        "invalid or missing sandbox token"
    );
}

#[tokio::test]
async fn console_session_db_codemode_token_skips_proxy_lookup_and_rechecks_principal() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let principal = fixture
        .principal("slack_dm", Some("T-codemode-home"), fixture.admin)
        .await;
    sqlx::query(
        "INSERT INTO slack_bot_channels \
            (team_id, channel_id, name, bot_user_id, created_at, updated_at) \
         VALUES ('T-codemode-home', $1, 'general', 'U-bot', now(), now())",
    )
    .bind(fixture.name("channel"))
    .execute(&fixture.pool)
    .await
    .unwrap();
    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap()
            .with_sandbox_jwt(
                SandboxJwtConfig::new(
                    JWT_SECRET,
                    crate::auth::SANDBOX_TOKEN_AUDIENCE,
                    crate::auth::SANDBOX_TOKEN_ISSUER,
                )
                .unwrap(),
            ),
        );
    let probe_app = Router::new()
        .nest(
            "/api/v1/sandbox",
            test_sandbox_routes(GuardedRoutes::new(state.clone())).into_router(),
        )
        .with_state(state.clone());
    let app = build_router_with_app_state(state);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let principal_oid = oid("prn", principal);
    let codemode_claims = |claims: &mut Value| {
        claims["binding"] = json!("codemode");
        claims["exp"] = json!(now + 900);
        sandbox_token(JWT_SECRET, claims)
    };

    // No proxy exists for this token: the guard skips the proxy lookup and
    // accepts the live principal. The delegated Console route still works.
    let mut claims = sandbox_claims("", "codemode", &principal_oid, now);
    let auth = format!("Bearer {}", codemode_claims(&mut claims));
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("authorization", &auth)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let me = json_body(response).await;
    assert_eq!(me["data"]["auth_method"], "sandbox");
    assert_eq!(me["data"]["user"]["id"], oid("usr", fixture.admin));

    // Longer lifetimes, a non-empty proxy id, and an unknown principal are all
    // rejected.
    let mut too_long = sandbox_claims("", "codemode", &principal_oid, now);
    too_long["binding"] = json!("codemode");
    too_long["exp"] = json!(now + 901);
    let mut with_proxy = sandbox_claims("prx_missing", "codemode", &principal_oid, now);
    let mut unknown = sandbox_claims("", "codemode", &oid("prn", principal + 1_000_000), now);
    for (case, claims) in [
        ("long lifetime", sandbox_token(JWT_SECRET, &too_long)),
        ("proxy id", codemode_claims(&mut with_proxy)),
        ("unknown principal", codemode_claims(&mut unknown)),
    ] {
        let response = send(
            &probe_app,
            request(
                Method::GET,
                "/api/v1/sandbox/probe/sandbox",
                &[("authorization", &format!("Bearer {claims}"))],
                Body::empty(),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert_eq!(
            json_body(response).await["error"]["message"],
            "invalid sandbox token",
            "{case}"
        );
    }

    // The principal check is live: removing the principal revokes the token.
    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(principal)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let response = send(
        &probe_app,
        request(
            Method::GET,
            "/api/v1/sandbox/probe/sandbox",
            &[("authorization", &auth)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn console_session_db_sandbox_admin_jwt_acts_as_console_user() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let principal = fixture
        .principal("slack_dm", Some("T-console-home"), fixture.admin)
        .await;
    let (proxy_id, sandbox_name) = fixture.proxy(principal).await;
    sqlx::query(
        "INSERT INTO slack_bot_channels \
            (team_id, channel_id, name, bot_user_id, created_at, updated_at) \
         VALUES ('T-console-home', $1, 'general', 'U-bot', now(), now())",
    )
    .bind(fixture.name("channel"))
    .execute(&fixture.pool)
    .await
    .unwrap();

    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap()
            .with_sandbox_jwt(
                SandboxJwtConfig::new(
                    JWT_SECRET,
                    crate::auth::SANDBOX_TOKEN_AUDIENCE,
                    crate::auth::SANDBOX_TOKEN_ISSUER,
                )
                .unwrap(),
            ),
        );
    let app = build_router_with_app_state(state);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let token = sandbox_token(
        JWT_SECRET,
        &sandbox_claims(
            &oid("prx", proxy_id),
            &sandbox_name,
            &oid("prn", principal),
            now,
        ),
    );
    let auth = format!("Bearer {token}");

    // The delegated credential reads an admin-only console route without a
    // cookie, Origin, or CSRF token.
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/roles",
            &[("authorization", &auth)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(json_body(response).await["data"].is_array());

    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("authorization", &auth)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(cookie(&response).is_none());
    let me = json_body(response).await;
    assert_eq!(me["data"]["auth_method"], "sandbox");
    assert_eq!(me["data"]["csrf_token"], Value::Null);
    assert_eq!(me["data"]["user"]["id"], oid("usr", fixture.admin));
    assert_eq!(me["data"]["nav"]["api_keys"], false);

    // A key outlives the delegation, so a sandbox cannot mint one.
    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/console/api_keys",
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            Body::from(r#"{"data":{"name":"from-a-sandbox"}}"#),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = send(
        &app,
        request(
            Method::DELETE,
            "/api/v1/console/session",
            &[("authorization", &auth)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(cookie(&response).is_none());

    // A write needs neither a cookie nor a CSRF header either.
    let foreign_id = fixture.name("delegated");
    let body = json!({"data": {"foreign_id": foreign_id, "kind": "workflow"}});
    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/console/principals",
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            Body::from(body.to_string()),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    // A sandbox may point a secret at an
    // external store, but never supply an inline value or an OAuth credential,
    // never edit an OAuth-backed secret, and never delete a secret.
    let secret_body = |source: Value| {
        json!({"data": {
            "foreign_id": fixture.name("delegated-secret"),
            "name": "Delegated secret",
            "kind": "custom",
            "inject_config": {"query_param": "delegated"},
            "source": source,
            "rules": [{"host": "delegated.example.test", "http_methods": ["GET"], "paths": ["/"]}],
        }})
    };
    let delegated_write = |method: Method, path: String, body: Value| {
        request(
            method,
            &path,
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            Body::from(body.to_string()),
        )
    };
    for source_type in ["control_plane", "token_broker"] {
        let response = send(
            &app,
            delegated_write(
                Method::POST,
                "/api/v1/console/static_secrets".to_owned(),
                secret_body(json!({"source_type": source_type, "secret": "inline-value"})),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{source_type}");
        assert_eq!(
            json_body(response).await["error"]["message"],
            format!(
                "{source_type} sources cannot be set from a sandbox; reference an external store"
            )
        );
    }
    let response = send(
        &app,
        delegated_write(
            Method::POST,
            "/api/v1/console/static_secrets".to_owned(),
            secret_body(json!({"source_type": "env", "config": {"var": "DELEGATED_SECRET"}})),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let secret_oid = json_body(response).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = send(
        &app,
        delegated_write(
            Method::PATCH,
            format!("/api/v1/console/static_secrets/{secret_oid}"),
            json!({"data": {"source": {"source_type": "control_plane", "secret": "inline-value"}}}),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = send(
        &app,
        request(
            Method::DELETE,
            &format!("/api/v1/console/static_secrets/{secret_oid}"),
            &[("authorization", &auth)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // A bearer API key is still not a console credential.
    let api_key = fixture
        .api_key(fixture.admin, &fixture.name("token"), false)
        .await;
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/roles",
            &[("authorization", &format!("Bearer {api_key}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "session_required"
    );

    // The session-only admin actions are not part of `operator.api`: the same
    // API key cannot read system settings or approve users.
    for path in [
        "/api/v1/console/system_settings",
        &format!(
            "/api/v1/console/users/{}/approve",
            oid("usr", fixture.admin)
        ),
    ] {
        let method = if path.ends_with("/approve") {
            Method::POST
        } else {
            Method::GET
        };
        let response = send(
            &app,
            request(
                method,
                path,
                &[("authorization", &format!("Bearer {api_key}"))],
                Body::empty(),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(
            json_body(response).await["error"]["details"]["reason"],
            "session_required",
            "{path}"
        );
    }

    // A valid sandbox token for a non-DM principal is not a console credential.
    let channel_principal = fixture
        .principal("slack_channel", Some("T-console-home"), fixture.admin)
        .await;
    let (channel_proxy, channel_sandbox) = fixture.proxy(channel_principal).await;
    let channel_token = sandbox_token(
        JWT_SECRET,
        &sandbox_claims(
            &oid("prx", channel_proxy),
            &channel_sandbox,
            &oid("prn", channel_principal),
            now,
        ),
    );
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/roles",
            &[("authorization", &format!("Bearer {channel_token}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The internal service host carries the same delegated credential but not
    // the cookie-authenticated console surface.
    const INTERNAL_HOST: &str = "centaur-api.centaur.svc.cluster.local";
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/roles",
            &[("host", INTERNAL_HOST), ("authorization", &auth)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let session_config = ConsoleSessionConfig::from_settings(
        Some(SESSION_SECRET),
        Some("https://console.example.test"),
    )
    .unwrap()
    .unwrap();
    let session = session_config
        .cookie()
        .set_cookie_header(&crate::console::session_cookie::ConsoleSession::signed_in(
            fixture.admin,
        ))
        .unwrap();
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/roles",
            &[
                ("host", INTERNAL_HOST),
                ("cookie", session.to_str().unwrap()),
            ],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn console_session_db_sandbox_delegate_is_rechecked_live() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let principal = fixture
        .principal("slack_dm", Some("T-console-home"), fixture.admin)
        .await;
    let (proxy_id, sandbox_name) = fixture.proxy(principal).await;
    sqlx::query(
        "INSERT INTO slack_bot_channels \
            (team_id, channel_id, name, bot_user_id, created_at, updated_at) \
         VALUES ('T-console-home', $1, 'general', 'U-bot', now(), now())",
    )
    .bind(fixture.name("channel"))
    .execute(&fixture.pool)
    .await
    .unwrap();

    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap()
            .with_sandbox_jwt(
                SandboxJwtConfig::new(
                    JWT_SECRET,
                    crate::auth::SANDBOX_TOKEN_AUDIENCE,
                    crate::auth::SANDBOX_TOKEN_ISSUER,
                )
                .unwrap(),
            ),
        );
    let app = build_router_with_app_state(state);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let token = sandbox_token(
        JWT_SECRET,
        &sandbox_claims(
            &oid("prx", proxy_id),
            &sandbox_name,
            &oid("prn", principal),
            now,
        ),
    );
    let auth = format!("Bearer {token}");

    let response = send_console_roles(&app, &auth).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Demoting the linked admin revokes the delegated Console capability on the
    // next request even though the token still verifies.
    sqlx::query("UPDATE users SET admin = false WHERE id = $1")
        .bind(fixture.admin)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let response = send_console_roles(&app, &auth).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "session_required"
    );

    // Re-promoting but disabling the account does the same.
    sqlx::query("UPDATE users SET admin = true, status = 'disabled' WHERE id = $1")
        .bind(fixture.admin)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let response = send_console_roles(&app, &auth).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The proxy binding is re-read too: reassigning it invalidates the token.
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1")
        .bind(fixture.admin)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let other = fixture
        .principal("other_dm", Some("T-console-home"), fixture.admin)
        .await;
    sqlx::query("UPDATE proxies SET principal_id = $1 WHERE id = $2")
        .bind(other)
        .bind(proxy_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let response = send_console_roles(&app, &auth).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "session_required"
    );
}

/// The workflow runtime's in-process force-start path, against a real
/// `WorkflowRuntime` and the absurd queue tables: the handler queues through
/// the runtime production uses.
#[tokio::test]
async fn console_session_db_workflow_force_start_uses_in_process_runtime() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use centaur_iron_control::{IronControlClient, IronControlError, Principal};
    use centaur_sandbox_core::{
        ObservedSandbox, SandboxBackend, SandboxError, SandboxHandle, SandboxId, SandboxIo,
        SandboxResult, SandboxSpec, SandboxStatus,
    };
    use centaur_session_runtime::{SandboxRuntime, SessionPrincipalRegistrar, SessionRuntime};
    use centaur_session_sqlx::PgSessionStore;
    use centaur_workflows::{
        WorkflowDiscoveryClient, WorkflowHostSandboxRuntime, WorkflowPrincipalRegistrar,
        WorkflowRuntime,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    let Some(fixture) = Fixture::new().await else {
        return;
    };

    let queues_exist: bool = sqlx::query_scalar("select to_regclass('absurd.queues') is not null")
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    if !queues_exist {
        sqlx::raw_sql(include_str!(
            "../../../centaur-session-sqlx/migrations/0007_absurd_workflows.sql"
        ))
        .execute(&fixture.pool)
        .await
        .expect("install absurd schema in the test database");
    }

    struct TestBackend;
    #[async_trait]
    impl SandboxBackend for TestBackend {
        fn name(&self) -> &'static str {
            "test"
        }

        async fn create(&self, _spec: SandboxSpec) -> SandboxResult<SandboxHandle> {
            Ok(SandboxHandle::new(
                SandboxId::new("test-sandbox"),
                self.name(),
            ))
        }

        async fn open_io(&self, _id: &SandboxId) -> SandboxResult<SandboxIo> {
            Err(SandboxError::Unsupported {
                backend: self.name(),
                operation: "open_io",
            })
        }

        async fn status(&self, _id: &SandboxId) -> SandboxResult<SandboxStatus> {
            Ok(SandboxStatus::Running)
        }

        async fn observe(&self, id: &SandboxId) -> SandboxResult<ObservedSandbox> {
            Ok(ObservedSandbox::new(
                id.clone(),
                self.name(),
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
            Err(SandboxError::Unsupported {
                backend: self.name(),
                operation: "pause",
            })
        }

        async fn resume(&self, _id: &SandboxId) -> SandboxResult<()> {
            Err(SandboxError::Unsupported {
                backend: self.name(),
                operation: "resume",
            })
        }
    }

    struct TestRegistrar;
    #[async_trait]
    impl SessionPrincipalRegistrar for TestRegistrar {
        async fn register_session(
            &self,
            _thread_key: &str,
            _metadata: Option<&Value>,
            _create_if_missing: bool,
        ) -> Result<Principal, IronControlError> {
            Err(IronControlError::NotFound {
                resource: "test principal",
                ident: "force-start".to_owned(),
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
            Err(IronControlError::NotFound {
                resource: "test principal",
                ident: principal.to_owned(),
            })
        }
    }

    // The workflow runtime needs a discovery host. An empty discovery is all
    // this route needs and keeps python dependencies out of the test.
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let temp = TempDir(std::env::temp_dir().join(format!("centaur-workflow-{}", fixture.unique)));
    let workflows_dir = temp.0.join("workflows");
    std::fs::create_dir_all(&workflows_dir).unwrap();
    let host_path = temp.0.join("workflow_host.py");
    std::fs::write(
        &host_path,
        "import json, sys\nfor line in sys.stdin:\n    message = json.loads(line)\n    if message.get('type') == 'workflow.discover':\n        print(json.dumps({'type': 'workflow.discovery', 'workflows': []}), flush=True)\n        break\n",
    )
    .unwrap();

    let _env_guard = ENV_LOCK.lock().await;
    let names = [
        "PYTHON_WORKFLOW_HOST_PATH",
        "WORKFLOW_DIRS",
        "WORKFLOW_ENABLE_MODE",
        "WORKFLOW_RECONCILE_INTERVAL_SECS",
    ];
    let saved: Vec<_> = names
        .iter()
        .map(|name| (*name, std::env::var_os(name)))
        .collect();
    // SAFETY: ENV_LOCK serializes this test's process-environment mutation
    // with itself; the restored values are applied before the guard drops.
    unsafe {
        std::env::set_var("PYTHON_WORKFLOW_HOST_PATH", &host_path);
        std::env::set_var("WORKFLOW_DIRS", &workflows_dir);
        std::env::set_var("WORKFLOW_ENABLE_MODE", "all");
        std::env::set_var("WORKFLOW_RECONCILE_INTERVAL_SECS", "0");
    }

    let store = PgSessionStore::new(fixture.pool.clone());
    let session_runtime = SessionRuntime::new(
        store.clone(),
        SandboxRuntime::backend(Arc::new(TestBackend), SandboxSpec::new("test")),
        TestRegistrar,
    );
    // Workflow discovery runs in its own service; answer startup discovery with
    // an empty catalog so the runtime comes up without one.
    let discovery_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let discovery_url = format!("http://{}", discovery_listener.local_addr().unwrap());
    let discovery_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = discovery_listener.accept().await else {
                return;
            };
            let mut buffer = vec![0u8; 16 * 1024];
            let _ = stream.read(&mut buffer).await;
            let body = r#"{"workflows":[]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    let workflows = WorkflowRuntime::new(
        store,
        session_runtime.clone(),
        WorkflowHostSandboxRuntime::new(
            SandboxRuntime::backend(Arc::new(TestBackend), SandboxSpec::new("test")),
            SandboxSpec::new("workflow-host"),
        ),
        WorkflowDiscoveryClient::new(
            &discovery_url,
            &workflows_dir.to_string_lossy(),
            std::collections::BTreeMap::new(),
        ),
        WorkflowPrincipalRegistrar::new(IronControlClient::new(fixture.pool.clone())),
    )
    .await
    .expect("build the real workflow runtime");

    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap(),
        );
    state.mark_ready(
        session_runtime,
        Some(workflows),
        Some(fixture.pool.clone()),
        None,
    );
    let app = build_router_with_app_state(state);

    let response = login(&app, &fixture.admin_email, PASSWORD).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let signed_in_cookie = cookie(&response).expect("admin signs in");
    let response = send(
        &app,
        request(
            Method::GET,
            "/api/v1/console/me",
            &[("cookie", signed_in_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    let me_cookie = cookie(&response).unwrap_or_else(|| signed_in_cookie.clone());
    let _me = json_body(response).await;

    let workflow_name = fixture.name("force-start");
    let response = send(
        &app,
        request(
            Method::POST,
            &format!("/api/v1/console/workflows/{workflow_name}/runs"),
            &[origin(), ("cookie", me_cookie.as_str())],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json_body(response).await;
    assert_eq!(body["data"]["created"], true);
    let run_id = body["data"]["run_id"].as_str().unwrap();

    let queued_task: bool = sqlx::query_scalar(
        "select exists(select 1 from absurd.t_centaur_workflows \
         where params->>'workflow_name' = $1)",
    )
    .bind(&workflow_name)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert!(queued_task, "the runtime queued the force-started workflow");
    let queued_run: bool = sqlx::query_scalar(
        "select exists(select 1 from absurd.r_centaur_workflows where run_id = $1::uuid)",
    )
    .bind(run_id)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert!(queued_run, "the response names a queued absurd run");
    discovery_server.abort();

    for (name, value) in saved {
        // SAFETY: see the set block above; the guard still holds the lock.
        unsafe {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

/// Every list, role-grant, and sandbox-permission body carries exactly one
/// `data` envelope. A helper that wraps an already-enveloped value produced
/// `{"data":{"data":...}}`, which the SPA and the connector cannot read.
#[tokio::test]
async fn console_session_db_responses_have_exactly_one_data_envelope() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let secret_id: i64 = sqlx::query_scalar(
        "INSERT INTO static_secrets (name, foreign_id, labels, created_by_id, created_at, updated_at) \
         VALUES ($1, $2, '{}', $3, now(), now()) RETURNING id",
    )
    .bind(fixture.name("envelope-secret"))
    .bind(fixture.name("envelope-secret-foreign"))
    .bind(fixture.admin)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let principal = fixture
        .principal("slack_dm", Some("T-envelope"), fixture.admin)
        .await;
    let (proxy_id, sandbox_name) = fixture.proxy(principal).await;

    let sandbox_jwt = SandboxJwtConfig::new(
        JWT_SECRET,
        crate::auth::SANDBOX_TOKEN_AUDIENCE,
        crate::auth::SANDBOX_TOKEN_ISSUER,
    )
    .unwrap();
    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap()
            .with_sandbox_jwt(sandbox_jwt),
        );
    let app = build_router_with_app_state(state);

    let response = login(&app, &fixture.admin_email, PASSWORD).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let session = cookie(&response).expect("admin signs in");
    let get = |uri: String, auth: (&'static str, String)| {
        let app = app.clone();
        async move {
            let response = send(
                &app,
                request(
                    Method::GET,
                    &uri,
                    &[(auth.0, auth.1.as_str())],
                    Body::empty(),
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            json_body(response).await
        }
    };

    let list = get(
        "/api/v1/console/secrets?limit=200".to_owned(),
        ("cookie", session.clone()),
    )
    .await;
    assert!(list["data"].is_array(), "{list}");
    assert!(list["meta"]["total"].is_i64(), "{list}");

    let grants = get(
        format!(
            "/api/v1/console/secrets/static/{}/role_grants",
            oid("ssr", secret_id)
        ),
        ("cookie", session.clone()),
    )
    .await;
    assert!(grants["data"].is_array(), "{grants}");
    assert!(grants["assignable_roles"].is_array(), "{grants}");

    let token = format!("fake-api-key-envelope-{}", fixture.unique);
    fixture.api_key(fixture.admin, &token, false).await;
    let bearer = get(
        "/api/v1/static_secrets?limit=200".to_owned(),
        ("authorization", format!("Bearer {token}")),
    )
    .await;
    assert!(bearer["data"].is_array(), "{bearer}");
    assert!(bearer["meta"]["total"].is_i64(), "{bearer}");

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let sandbox = sandbox_token(
        JWT_SECRET,
        &sandbox_claims(
            &oid("prx", proxy_id),
            &sandbox_name,
            &oid("prn", principal),
            now,
        ),
    );
    let permissions = get(
        "/api/v1/sandbox/permissions".to_owned(),
        ("authorization", format!("Bearer {sandbox}")),
    )
    .await;
    assert_eq!(
        permissions["data"]["sandbox_id"], sandbox_name,
        "{permissions}"
    );
    assert!(permissions["data"].get("data").is_none(), "{permissions}");
}

/// The full router with sandbox tokens signed by [`JWT_SECRET`] accepted.
fn sandbox_app(fixture: &Fixture) -> Router {
    let state = AppState::unready(ApiAuthConfig::testing("test-secret"))
        .with_console_db(fixture.pool.clone())
        .with_console_write_db(fixture.pool.clone())
        .with_console_session(
            ConsoleSessionConfig::from_settings(
                Some(SESSION_SECRET),
                Some("https://console.example.test"),
            )
            .unwrap()
            .unwrap()
            .with_sandbox_jwt(
                SandboxJwtConfig::new(
                    JWT_SECRET,
                    crate::auth::SANDBOX_TOKEN_AUDIENCE,
                    crate::auth::SANDBOX_TOKEN_ISSUER,
                )
                .unwrap(),
            ),
        );
    build_router_with_app_state(state)
}

/// A sandbox token for `principal` through `proxy`, holding `capabilities`.
fn peer_spawn_token(proxy: &str, sandbox: &str, principal: &str, capabilities: &[&str]) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut claims = sandbox_claims(proxy, sandbox, principal, now);
    claims["capabilities"] = json!(capabilities);
    claims["console_delegate"] = json!(false);
    sandbox_token(JWT_SECRET, &claims)
}

async fn spawn_peer_request(app: &Router, token: &str, body: Value) -> Response {
    send(
        app,
        request(
            Method::POST,
            "/api/v1/sandbox/peers",
            &[
                ("authorization", &format!("Bearer {token}")),
                ("content-type", "application/json"),
            ],
            Body::from(body.to_string()),
        ),
    )
    .await
}

/// A proxy with its own sandbox name; `Fixture::proxy` reuses one name per
/// fixture, which would bind several sessions to the same sandbox.
async fn named_proxy(fixture: &Fixture, principal_id: i64, label: &str) -> (i64, String) {
    let name = fixture.name(&format!("sandbox-{label}"));
    let id = sqlx::query_scalar(
        "INSERT INTO proxies \
            (name, bearer_token_hash, principal_id, principal_assigned_at, created_at, updated_at) \
         VALUES ($1, $2, $3, now(), now(), now()) RETURNING id",
    )
    .bind(&name)
    .bind(hex::encode(Sha256::digest(name.as_bytes())))
    .bind(principal_id)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    (id, name)
}

async fn enable_peer_spawns(fixture: &Fixture, principal: i64) {
    sqlx::query("UPDATE principals SET sandbox_peer_spawns_enabled = true WHERE id = $1")
        .bind(principal)
        .execute(&fixture.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn sandbox_peer_spawn_is_refused_while_the_principal_has_it_disabled() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = sandbox_app(&fixture);
    let (user, _) = fixture.user("peer-off", "active", false).await;
    let principal = fixture.principal("slack_dm", None, user).await;
    let (proxy_id, sandbox) = fixture.proxy(principal).await;
    // A token minted while spawning was on still carries the capability; the
    // live setting decides.
    let token = peer_spawn_token(
        &oid("prx", proxy_id),
        &sandbox,
        &oid("prn", principal),
        &["sessions.spawn_peer", "sandbox.permissions"],
    );
    let response =
        spawn_peer_request(&app, &token, json!({"idempotency_key": "k", "brief": "b"})).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = json_body(response).await;
    assert_eq!(
        body["error"]["details"]["reason"], "spawn_peers_disabled",
        "{body}"
    );
}

#[tokio::test]
async fn sandbox_peer_spawn_requires_the_capability() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = sandbox_app(&fixture);
    let (user, _) = fixture.user("peer-nocap", "active", false).await;
    let principal = fixture.principal("slack_dm", None, user).await;
    enable_peer_spawns(&fixture, principal).await;
    let (proxy_id, sandbox) = fixture.proxy(principal).await;
    let token = peer_spawn_token(
        &oid("prx", proxy_id),
        &sandbox,
        &oid("prn", principal),
        &["sandbox.permissions"],
    );
    let response =
        spawn_peer_request(&app, &token, json!({"idempotency_key": "k", "brief": "b"})).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn sandbox_peer_spawn_takes_no_principal_or_parent_from_the_body() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = sandbox_app(&fixture);
    let (user, _) = fixture.user("peer-body", "active", false).await;
    let principal = fixture.principal("slack_dm", None, user).await;
    enable_peer_spawns(&fixture, principal).await;
    let (proxy_id, sandbox) = fixture.proxy(principal).await;
    let token = peer_spawn_token(
        &oid("prx", proxy_id),
        &sandbox,
        &oid("prn", principal),
        &["sessions.spawn_peer"],
    );
    for smuggled in [
        json!({"idempotency_key": "k", "brief": "b", "principal": "prn_someone_else"}),
        json!({"idempotency_key": "k", "brief": "b", "requester": "prn_someone_else"}),
        json!({"idempotency_key": "k", "brief": "b", "parent_thread_key": "slack:C1:1.2"}),
    ] {
        let response = spawn_peer_request(&app, &token, smuggled.clone()).await;
        assert!(
            response.status().is_client_error() && response.status() != StatusCode::FORBIDDEN,
            "{smuggled} -> {}",
            response.status()
        );
    }
}

#[tokio::test]
async fn sandbox_peer_spawn_refuses_a_code_mode_token_without_a_sandbox() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = sandbox_app(&fixture);
    let (user, _) = fixture.user("peer-codemode", "active", false).await;
    let principal = fixture.principal("slack_dm", None, user).await;
    enable_peer_spawns(&fixture, principal).await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut claims = sandbox_claims("", "", &oid("prn", principal), now);
    claims["binding"] = json!("codemode");
    claims["exp"] = json!(now + 600);
    claims["capabilities"] = json!(["sessions.spawn_peer"]);
    claims["console_delegate"] = json!(false);
    let token = sandbox_token(JWT_SECRET, &claims);
    let response =
        spawn_peer_request(&app, &token, json!({"idempotency_key": "k", "brief": "b"})).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = json_body(response).await;
    assert_eq!(
        body["error"]["details"]["reason"], "no_parent_session",
        "{body}"
    );
}

#[tokio::test]
async fn principal_peer_spawn_settings_persist_and_are_validated() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let app = sandbox_app(&fixture);
    let (user, _) = fixture.user("peer-settings", "active", false).await;
    let principal = fixture.principal("slack_dm", None, user).await;
    let token = fixture.name("peer-settings-key");
    fixture.api_key(fixture.admin, &token, false).await;
    let auth = format!("Bearer {token}");
    let path = format!("/api/v1/principals/{}", oid("prn", principal));

    let shown = json_body(
        send(
            &app,
            request(
                Method::GET,
                &path,
                &[("authorization", &auth)],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(
        shown["data"]["sandbox_peer_spawns_enabled"], false,
        "{shown}"
    );
    assert_eq!(
        shown["data"]["sandbox_peer_spawns_max_active"], 4,
        "{shown}"
    );
    assert_eq!(
        shown["data"]["sandbox_peer_spawns_max_per_parent"], 10,
        "{shown}"
    );

    let put = |body: Value| {
        request(
            Method::PUT,
            &path,
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            Body::from(json!({ "data": body }).to_string()),
        )
    };
    let response = send(
        &app,
        put(json!({
            "sandbox_peer_spawns_enabled": true,
            "sandbox_peer_spawns_max_active": 6,
            "sandbox_peer_spawns_max_per_parent": 25,
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let stored: (bool, i32, i32, i64) = sqlx::query_as(
        "SELECT sandbox_peer_spawns_enabled, sandbox_peer_spawns_max_active, \
                sandbox_peer_spawns_max_per_parent, sync_config_cache_version \
         FROM principals WHERE id = $1",
    )
    .bind(principal)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert_eq!((stored.0, stored.1, stored.2), (true, 6, 25));
    assert!(stored.3 > 0, "enabling spawns must re-sync the proxy token");

    for (attribute, value) in [
        ("sandbox_peer_spawns_max_active", 0),
        ("sandbox_peer_spawns_max_active", 101),
        ("sandbox_peer_spawns_max_per_parent", 1001),
    ] {
        let response = send(&app, put(json!({ attribute: value }))).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{attribute}={value}"
        );
        let body = json_body(response).await;
        assert!(body["error"]["details"].get(attribute).is_some(), "{body}");
    }
}

/// The route end to end against a real session runtime: the parent and the
/// principal come from the sandbox, replays reuse the peer, and the denials
/// name their reason. Needs `SESSION_SQLX_TEST_DATABASE_URL` for the session
/// tables as well as the Console database.
#[tokio::test]
async fn sandbox_peer_spawn_derives_the_parent_from_the_sandbox() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use centaur_iron_control::{IronControlError, Principal};
    use centaur_sandbox_core::{
        ObservedSandbox, SandboxBackend, SandboxError, SandboxHandle, SandboxId, SandboxIo,
        SandboxResult, SandboxSpec, SandboxStatus,
    };
    use centaur_session_core::{HarnessType, ThreadKey};
    use centaur_session_runtime::{SandboxRuntime, SessionPrincipalRegistrar, SessionRuntime};
    use centaur_session_sqlx::PgSessionStore;

    struct IdleBackend(tokio::sync::mpsc::UnboundedSender<Option<String>>);
    #[async_trait]
    impl SandboxBackend for IdleBackend {
        fn name(&self) -> &'static str {
            "idle"
        }
        async fn create(&self, spec: SandboxSpec) -> SandboxResult<SandboxHandle> {
            self.0.send(spec.iron_control_requester_principal).unwrap();
            Err(SandboxError::Unsupported {
                backend: "idle",
                operation: "create",
            })
        }
        async fn open_io(&self, _id: &SandboxId) -> SandboxResult<SandboxIo> {
            Err(SandboxError::Unsupported {
                backend: "idle",
                operation: "open_io",
            })
        }
        async fn status(&self, _id: &SandboxId) -> SandboxResult<SandboxStatus> {
            Ok(SandboxStatus::Running)
        }
        async fn observe(&self, id: &SandboxId) -> SandboxResult<ObservedSandbox> {
            Ok(ObservedSandbox::new(
                id.clone(),
                "idle",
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
            Err(SandboxError::Unsupported {
                backend: "idle",
                operation: "pause",
            })
        }
        async fn resume(&self, _id: &SandboxId) -> SandboxResult<()> {
            Err(SandboxError::Unsupported {
                backend: "idle",
                operation: "resume",
            })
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

    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let Ok(session_url) = env::var("SESSION_SQLX_TEST_DATABASE_URL") else {
        eprintln!("skipping: set SESSION_SQLX_TEST_DATABASE_URL for the session tables");
        return;
    };
    let store = PgSessionStore::connect(&session_url)
        .await
        .expect("connect session db");
    store
        .run_migrations(centaur_session_sqlx::TextSearchBackend::Postgres)
        .await
        .expect("migrate session db");

    let (user, _) = fixture.user("peer-e2e", "active", false).await;
    let principal = fixture.principal("slack_dm", None, user).await;
    enable_peer_spawns(&fixture, principal).await;
    let principal_oid = oid("prn", principal);
    let (proxy_id, sandbox) = named_proxy(&fixture, principal, "parent").await;

    let bind = |thread_key: String, sandbox: String, bound_principal: String| {
        let store = store.clone();
        async move {
            let key = ThreadKey::parse(thread_key).unwrap();
            store
                .create_or_get_session(
                    &key,
                    &HarnessType::ClaudeCode,
                    None,
                    json!({}),
                    Default::default(),
                )
                .await
                .unwrap();
            sqlx::query(
                "update sessions set sandbox_id = $2, iron_control_principal = $3 where thread_key = $1",
            )
            .bind(key.as_str())
            .bind(sandbox)
            .bind(bound_principal)
            .execute(store.pool())
            .await
            .unwrap();
            key
        }
    };
    let parent = bind(
        format!("slack:C1:{}", fixture.unique),
        sandbox.clone(),
        principal_oid.clone(),
    )
    .await;

    let pool = store.pool().clone();
    let (created, mut sandbox_requesters) = tokio::sync::mpsc::unbounded_channel();
    let state = AppState::ready_with_pool(
        SessionRuntime::new(
            store.clone(),
            SandboxRuntime::backend(Arc::new(IdleBackend(created)), SandboxSpec::new("idle")),
            AcceptingRegistrar,
        ),
        None,
        Some(pool),
        ApiAuthConfig::testing("test-secret"),
    )
    .with_console_db(fixture.pool.clone())
    .with_console_write_db(fixture.pool.clone())
    .with_console_session(
        ConsoleSessionConfig::from_settings(
            Some(SESSION_SECRET),
            Some("https://console.example.test"),
        )
        .unwrap()
        .unwrap()
        .with_sandbox_jwt(
            SandboxJwtConfig::new(
                JWT_SECRET,
                crate::auth::SANDBOX_TOKEN_AUDIENCE,
                crate::auth::SANDBOX_TOKEN_ISSUER,
            )
            .unwrap(),
        ),
    );
    let runtime = state.runtime().unwrap();
    let app = build_router_with_app_state(state);
    let token = |proxy: i64, sandbox: &str| {
        peer_spawn_token(
            &oid("prx", proxy),
            sandbox,
            &principal_oid,
            &["sessions.spawn_peer"],
        )
    };
    let parent_token = token(proxy_id, &sandbox);
    let body =
        |key: &str| json!({"idempotency_key": key, "name": "verify", "brief": "Run the tests."});

    let stop = |bearer: &str, body: Value| {
        request(
            Method::POST,
            "/api/v1/sandbox/peers/stop",
            &[
                ("authorization", &format!("Bearer {bearer}")),
                ("content-type", "application/json"),
            ],
            Body::from(body.to_string()),
        )
    };
    let stop_token = peer_spawn_token(
        &oid("prx", proxy_id),
        &sandbox,
        &principal_oid,
        &["sessions.stop_peer"],
    );
    assert_eq!(
        send(&app, stop(&parent_token, json!({"all":true})))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&app, stop(&stop_token, json!({}))).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        send(
            &app,
            stop(&stop_token, json!({"all":true,"execution_id":"other"}))
        )
        .await
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        send(&app, stop(&stop_token, json!({"execution_id":"unrelated"})))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let empty = send(&app, stop(&stop_token, json!({"all":true}))).await;
    assert_eq!(empty.status(), StatusCode::OK);
    assert_eq!(json_body(empty).await["data"]["peers"], json!([]));
    let response = spawn_peer_request(&app, &parent_token, body("one")).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let first = json_body(response).await;
    let child = first["data"]["thread_key"].as_str().unwrap().to_owned();
    assert!(child.starts_with("peer:"), "{first}");
    assert_eq!(first["data"]["principal_id"], principal_oid);
    assert_eq!(first["data"]["parent_thread_key"], parent.as_str());
    assert_eq!(first["data"]["replayed"], false);
    let receive_timeout = std::time::Duration::from_secs(10);
    assert_eq!(
        tokio::time::timeout(receive_timeout, sandbox_requesters.recv())
            .await
            .unwrap(),
        Some(None),
    );

    let response = spawn_peer_request(&app, &parent_token, body("one")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let replay = json_body(response).await;
    assert_eq!(replay["data"]["thread_key"], child.as_str());
    assert_eq!(
        replay["data"]["execution_id"],
        first["data"]["execution_id"]
    );
    assert_eq!(replay["data"]["replayed"], true);

    let mut changed_model = body("one");
    changed_model["model"] = json!("opus");
    let response = spawn_peer_request(&app, &parent_token, changed_model).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    // nanocode turns run in the brain, where the peer limits cannot see them.
    let response = spawn_peer_request(
        &app,
        &parent_token,
        json!({"idempotency_key": "nano", "brief": "Run the tests.", "harness_type": "nanocode"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "harness_not_supported"
    );

    // The per-parent lifetime limit, which finished peers still count.
    sqlx::query("UPDATE principals SET sandbox_peer_spawns_max_per_parent = 2 WHERE id = $1")
        .bind(principal)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let requester = fixture.principal("console_user", None, user).await;
    let requester_oid = oid("prn", requester);
    sqlx::query("UPDATE proxies SET requester_principal_id = $1 WHERE id = $2")
        .bind(requester)
        .bind(proxy_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
    // A token from before reassignment cannot acquire the new user's authority.
    assert_eq!(
        spawn_peer_request(&app, &parent_token, body("two"))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut claims = sandbox_claims(
        &oid("prx", proxy_id),
        &sandbox,
        &principal_oid,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    );
    claims["capabilities"] = json!(["sessions.spawn_peer"]);
    claims["requester"] = json!(requester_oid);
    let parent_token = sandbox_token(JWT_SECRET, &claims);
    // Replaying the first spawn under a requester must not upgrade that execution.
    let replay = spawn_peer_request(&app, &parent_token, body("one")).await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(
        store
            .peer_execution_requester(&child, first["data"]["execution_id"].as_str().unwrap())
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        spawn_peer_request(&app, &parent_token, body("two"))
            .await
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        tokio::time::timeout(receive_timeout, sandbox_requesters.recv())
            .await
            .unwrap(),
        Some(Some(requester_oid)),
    );
    let response = spawn_peer_request(&app, &parent_token, body("three")).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let limited = json_body(response).await;
    assert_eq!(
        limited["error"]["details"]["reason"], "limit_reached",
        "{limited}"
    );
    assert_eq!(
        limited["error"]["details"]["limit"], "max_peers_per_parent",
        "{limited}"
    );
    assert_eq!(limited["error"]["details"]["max"], 2, "{limited}");

    // The peer's own sandbox may not spawn.
    let (peer_proxy, peer_sandbox) = named_proxy(&fixture, principal, "peer").await;
    bind(child.clone(), peer_sandbox.clone(), principal_oid.clone()).await;
    let response =
        spawn_peer_request(&app, &token(peer_proxy, &peer_sandbox), body("nested")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "peer_of_peer"
    );

    // A sandbox no session claims has no parent.
    let (lonely_proxy, lonely_sandbox) = named_proxy(&fixture, principal, "lonely").await;
    let response =
        spawn_peer_request(&app, &token(lonely_proxy, &lonely_sandbox), body("lonely")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "no_parent_session"
    );

    // A session running as someone else is not this principal's parent.
    let (other_proxy, other_sandbox) = named_proxy(&fixture, principal, "other").await;
    bind(
        format!("slack:C2:{}", fixture.unique),
        other_sandbox.clone(),
        "prn_someoneelse".to_owned(),
    )
    .await;
    let response =
        spawn_peer_request(&app, &token(other_proxy, &other_sandbox), body("other")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "parent_principal_mismatch"
    );

    // A refusal or busy answer reached after step 1 yields to a same-key
    // spawn that committed meanwhile ("one" did); a binding or identity
    // refusal doesn't, and nothing overrides a refusal for an uncommitted key.
    {
        use axum::response::IntoResponse;
        use centaur_session_runtime::SpawnPeerInput;
        use centaur_session_sqlx::PeerSpawnLimits;

        use crate::console::areas::peers::prefer_committed_replay;

        let input = |key: &'static str| SpawnPeerInput {
            principal: &principal_oid,
            parent_thread_key: &parent,
            idempotency_key: key,
            name: Some("verify"),
            brief: "Run the tests.",
            harness_type: None,
            model: None,
            limits: PeerSpawnLimits {
                max_active_per_principal: 4,
                max_per_parent: 10,
            },
            sandbox_id: &sandbox,
        };
        for (refused, expected) in [
            (StatusCode::TOO_MANY_REQUESTS, StatusCode::OK),
            (StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK),
            (StatusCode::CONFLICT, StatusCode::OK),
            (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        ] {
            let response = prefer_committed_replay(
                &runtime,
                input("one"),
                Ok((refused, "refused").into_response()),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), expected, "{refused}");
            if expected == StatusCode::OK {
                let replay = json_body(response).await;
                assert_eq!(replay["data"]["thread_key"], child.as_str());
                assert_eq!(replay["data"]["replayed"], true);
            }
        }
        // An error is checked by the status it answers with.
        let response = prefer_committed_replay(
            &runtime,
            input("one"),
            Err(crate::ApiError::BadRequest(
                "nanocode is not enabled".to_owned(),
            )),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = prefer_committed_replay(
            &runtime,
            input("never-committed"),
            Ok((StatusCode::TOO_MANY_REQUESTS, "refused").into_response()),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    // Another admission holding the principal's peer-spawn lock past the
    // session-side lock timeout makes this one busy, not a 500.
    let mut holder = store.pool().acquire().await.unwrap();
    sqlx::query("select pg_advisory_lock(hashtextextended('centaur:peer-spawn:' || $1::text, 0))")
        .bind(&principal_oid)
        .execute(&mut *holder)
        .await
        .unwrap();
    let response = spawn_peer_request(&app, &parent_token, body("busy")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "peer_spawn_busy"
    );
    sqlx::query(
        "select pg_advisory_unlock(hashtextextended('centaur:peer-spawn:' || $1::text, 0))",
    )
    .bind(&principal_oid)
    .execute(&mut *holder)
    .await
    .unwrap();
    drop(holder);

    // Once spawning is off, a replay is still answered (it creates nothing),
    // and a new spawn is refused.
    sqlx::query("UPDATE principals SET sandbox_peer_spawns_enabled = false WHERE id = $1")
        .bind(principal)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let response = spawn_peer_request(&app, &parent_token, body("one")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let replay = json_body(response).await;
    assert_eq!(replay["data"]["thread_key"], child.as_str());
    assert_eq!(replay["data"]["replayed"], true);
    let response = spawn_peer_request(&app, &parent_token, body("after-disable")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["error"]["details"]["reason"],
        "spawn_peers_disabled"
    );
}

async fn session_test_store() -> centaur_session_sqlx::PgSessionStore {
    use centaur_session_sqlx::{PgSessionStore, TextSearchBackend};
    static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    let url =
        env::var("SESSION_SQLX_TEST_DATABASE_URL").expect("board test needs a session database");
    let store = PgSessionStore::connect(&url).await.unwrap();
    MIGRATED
        .get_or_init(|| async {
            store
                .run_migrations(TextSearchBackend::Postgres)
                .await
                .unwrap();
        })
        .await;
    store
}

#[tokio::test]
async fn swarm_board_claim_park_wake_and_stop() {
    use centaur_session_core::ThreadKey;
    let Some(f) = Fixture::new().await else {
        return;
    };
    let store = session_test_store().await;
    let pool = store.pool();
    let runtime = crate::tests::board_test_runtime(store.clone());
    let state = AppState::ready_with_pool(
        runtime,
        None,
        Some(pool.clone()),
        ApiAuthConfig::testing("test"),
    )
    .with_console_db(f.pool.clone())
    .with_console_write_db(f.pool.clone())
    .with_console_session(
        ConsoleSessionConfig::from_settings(
            Some(SESSION_SECRET),
            Some("https://console.example.test"),
        )
        .unwrap()
        .unwrap()
        .with_sandbox_jwt(
            SandboxJwtConfig::new(
                JWT_SECRET,
                crate::auth::SANDBOX_TOKEN_AUDIENCE,
                crate::auth::SANDBOX_TOKEN_ISSUER,
            )
            .unwrap(),
        ),
    );
    let app = build_router_with_app_state(state);
    let pid = f.principal("slack_channel", None, f.admin).await;
    let principal = oid("prn", pid);
    let channel = format!("C{}", f.unique);
    sqlx::query(
        "update principals set slack_channel_id=$1,sandbox_peer_spawns_enabled=true where id=$2",
    )
    .bind(&channel)
    .bind(pid)
    .execute(&f.pool)
    .await
    .unwrap();
    let requester = f.principal("console_user", None, f.admin).await;
    let requester_oid = oid("prn", requester);
    let root = format!("slack:{channel}:12345.123456");
    let peer = format!("peer:{}", f.unique);
    let parent_id = f.name("exe_parent");
    let prior = f.name("exe_peer");
    let mut tokens = vec![];
    let mut sandboxes = vec![];
    for (key, exec, name) in [(&root, &parent_id, "root"), (&peer, &prior, "worker")] {
        let (proxy, sandbox) = named_proxy(&f, pid, name).await;
        sqlx::query("update proxies set requester_principal_id=$1 where id=$2")
            .bind(requester)
            .bind(proxy)
            .execute(&f.pool)
            .await
            .unwrap();
        let mut claims = sandbox_claims(
            &oid("prx", proxy),
            &sandbox,
            &principal,
            time::OffsetDateTime::now_utc().unix_timestamp(),
        );
        claims["requester"] = json!(requester_oid);
        claims["capabilities"] = json!(["swarm.board"]);
        tokens.push(sandbox_token(JWT_SECRET, &claims));
        sqlx::query("insert into sessions(thread_key,sandbox_id,iron_control_principal,harness_type,status,metadata) values($1,$2,$3,'claudecode','executing',$4)")
            .bind(key).bind(&sandbox).bind(&principal).bind(json!({"peer":{"name":name}})).execute(pool).await.unwrap();
        sandboxes.push(sandbox);
        sqlx::query("insert into session_executions(execution_id,thread_key,status,request) values($1,$2,'running',$3)")
            .bind(exec).bind(key).bind(json!({"input_lines":[],"metadata":{"model":"opus"}})).execute(pool).await.unwrap();
    }
    sqlx::query("insert into session_peer_spawns(principal,parent_thread_key,child_thread_key,idempotency_key,request_digest,state,execution_id,requester_principal) values($1,$2,$3,'key','digest','started',$4,$5)")
        .bind(&principal).bind(&root).bind(&peer).bind(&prior).bind(&requester_oid).execute(pool).await.unwrap();
    let call = |index: usize, path: &str, body: Value| {
        request(
            Method::POST,
            path,
            &[
                ("authorization", &format!("Bearer {}", tokens[index])),
                ("content-type", "application/json"),
            ],
            Body::from(body.to_string()),
        )
    };
    let board = "/api/v1/sandbox/swarm/board";
    let park = "/api/v1/sandbox/swarm/park";
    let claim = json!({"kind":"CLAIM","item":"Q1","message":"I own this","request_key":"take"});
    let (a, b) = tokio::join!(
        send(&app, call(0, board, claim.clone())),
        send(&app, call(1, board, claim.clone()))
    );
    let statuses = [a.status(), b.status()];
    assert!(
        statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::CONFLICT),
        "{statuses:?}"
    );
    let winner = usize::from(statuses[1] == StatusCode::OK);
    assert_eq!(
        json_body(send(&app, call(winner, board, claim)).await).await["data"]["replayed"],
        true
    );
    let wait = json!({"kind":"VERIFIED","item":"Q1","after":0});
    assert_eq!(
        send(&app, call(1, park, wait.clone())).await.status(),
        StatusCode::OK
    );
    let event =
        json!({"kind":"VERIFIED","item":"Q1","message":"tests passed","request_key":"verify"});
    let id = json_body(send(&app, call(0, board, event.clone())).await).await["data"]["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        json_body(send(&app, call(0, board, event)).await).await["data"]["id"],
        id
    );
    let read = |after: i64| {
        request(
            Method::GET,
            &format!("{board}?after={after}"),
            &[("authorization", &format!("Bearer {}", tokens[1]))],
            Body::empty(),
        )
    };
    let page = json_body(send(&app, read(0)).await).await;
    let events = page["data"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["author"], root);
    assert_eq!(events[1]["name"], "coordinator");
    assert_eq!(
        json_body(send(&app, read(id)).await).await["data"]["events"],
        json!([])
    );
    sqlx::query("update principals set slack_channel_id='OTHER' where id=$1")
        .bind(pid)
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(send(&app, read(0)).await.status(), StatusCode::FORBIDDEN);
    sqlx::query("update principals set slack_channel_id=$1 where id=$2")
        .bind(&channel)
        .bind(pid)
        .execute(&f.pool)
        .await
        .unwrap();
    let admit = || crate::swarm_wakes::admit(pool, &f.pool, &prior, &principal);
    assert!(
        admit().await.unwrap().is_none(),
        "old execution must end first"
    );
    sqlx::query("update session_executions set status='completed' where execution_id in ($1,$2)")
        .bind(&prior)
        .bind(parent_id)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        send(&app, call(1, park, wait.clone())).await.status(),
        StatusCode::FORBIDDEN
    );
    // A registered wait survives a policy denial. A later scan must check the
    // current policy and the active population again before consuming it.
    sqlx::query("update principals set sandbox_peer_spawns_enabled=false where id=$1")
        .bind(pid)
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(admit().await.unwrap().is_none());
    sqlx::query("update principals set sandbox_peer_spawns_enabled=true, sandbox_peer_spawns_max_active=1 where id=$1").bind(pid).execute(&f.pool).await.unwrap();
    let other = format!("peer:busy-{}", f.unique);
    let other_exec = f.name("exe_busy");
    sqlx::query(
        "insert into sessions(thread_key,harness_type,status) values($1,'claudecode','executing')",
    )
    .bind(&other)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "insert into session_executions(execution_id,thread_key,status) values($1,$2,'running')",
    )
    .bind(&other_exec)
    .bind(&other)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("insert into session_peer_spawns(principal,parent_thread_key,child_thread_key,idempotency_key,request_digest,state,execution_id) values($1,$2,$3,'busy','busy','started',$4)")
        .bind(&principal).bind(&root).bind(&other).bind(&other_exec).execute(pool).await.unwrap();
    assert!(
        admit().await.unwrap().is_none(),
        "a full principal cannot wake another peer"
    );
    sqlx::query("update session_executions set status='completed' where execution_id=$1")
        .bind(other_exec)
        .execute(pool)
        .await
        .unwrap();
    let (a, b) = tokio::join!(admit(), admit());
    let wakes: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
    assert_eq!(wakes.len(), 1);
    let (child, wake) = &wakes[0];
    assert_eq!(child, &peer);
    assert_eq!(
        store.peer_execution_requester(&peer, wake).await.unwrap(),
        Some(requester_oid)
    );
    assert!(store.is_admitted_peer_execution(&peer, wake).await.unwrap());
    let input = store.execution_request(wake).await.unwrap();
    let line: Value = serde_json::from_str(input["input_lines"][0].as_str().unwrap()).unwrap();
    assert_eq!(line["model"], "opus");
    assert!(
        line["message"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("tests passed")
    );
    sqlx::query("update session_executions set status='running' where execution_id=$1")
        .bind(wake)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        send(&app, call(1, park, wait)).await.status(),
        StatusCode::OK
    );
    sqlx::query("update session_executions set status='completed' where execution_id=$1")
        .bind(wake)
        .execute(pool)
        .await
        .unwrap();
    assert!(
        crate::swarm_wakes::admit(pool, &f.pool, wake, &principal)
            .await
            .unwrap()
            .is_none(),
        "cannot wake twice on the same event"
    );
    let stopped = store
        .request_peer_stops(
            &ThreadKey::parse(root).unwrap(),
            &sandboxes[0],
            &principal,
            Some(&prior),
        )
        .await
        .unwrap();
    assert_eq!(stopped[0].status, "cancelled");
    let pending: bool =
        sqlx::query_scalar("select exists(select 1 from swarm_board_waits where peer=$1)")
            .bind(peer)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(!pending);
}

#[tokio::test]
async fn swarm_boards_admin_read_api_auth_parity_and_dump() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let store = session_test_store().await;
    let pool = store.pool();
    let runtime = crate::tests::board_test_runtime(store.clone());
    let state = AppState::ready_with_pool(
        runtime,
        None,
        Some(pool.clone()),
        ApiAuthConfig::testing("test"),
    )
    .with_console_db(f.pool.clone())
    .with_console_write_db(f.pool.clone())
    .with_console_session(
        ConsoleSessionConfig::from_settings(
            Some(SESSION_SECRET),
            Some("https://console.example.test"),
        )
        .unwrap()
        .unwrap()
        .with_sandbox_jwt(
            SandboxJwtConfig::new(
                JWT_SECRET,
                crate::auth::SANDBOX_TOKEN_AUDIENCE,
                crate::auth::SANDBOX_TOKEN_ISSUER,
            )
            .unwrap(),
        ),
    );
    let app = build_router_with_app_state(state);

    // Credentials: active admin (cookie + API key), active non-admin (cookie + API key),
    // and a non-delegated sandbox token holding `swarm.board`.
    let admin_login = login(&app, &f.admin_email, PASSWORD).await;
    assert_eq!(admin_login.status(), StatusCode::FOUND);
    let admin_cookie = cookie(&admin_login).expect("admin cookie");

    let admin_key = format!("iak_{}{}", f.unique, f.unique);
    f.api_key(f.admin, &admin_key, false).await;

    let member_email = format!("member-{}@example.com", f.unique);
    let member_id = insert_user(
        &f.pool,
        &member_email,
        "active",
        false,
        Some(hash(PASSWORD, DEFAULT_COST).unwrap().as_str()),
    )
    .await;
    let member_login = login(&app, &member_email, PASSWORD).await;
    assert_eq!(member_login.status(), StatusCode::FOUND);
    let member_cookie = cookie(&member_login).expect("member cookie");

    let member_key = format!("iak_m{}{}", &f.unique[..31], f.unique);
    f.api_key(member_id, &member_key, false).await;

    let pid = f.principal("slack_channel", None, f.admin).await;
    let principal = oid("prn", pid);
    let (proxy_id, sandbox_name) = named_proxy(&f, pid, "sbx").await;
    let mut sbx_claims = sandbox_claims(
        &oid("prx", proxy_id),
        &sandbox_name,
        &principal,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    );
    sbx_claims["capabilities"] = json!(["swarm.board"]);
    let sbx_token = sandbox_token(JWT_SECRET, &sbx_claims);

    // Also mint a valid delegated admin sandbox token (Slack DM in home workspace linked
    // to active admin) to prove delegated sandbox credentials are rejected from swarm board admin reads.
    let home_team = format!("T-home-{}", &f.unique[..12]);
    let dm_pid = f.principal("slack_dm", Some(&home_team), f.admin).await;
    let (dm_proxy_id, dm_sandbox_name) = named_proxy(&f, dm_pid, "dm-sbx").await;
    sqlx::query(
        "INSERT INTO slack_bot_channels \
         (team_id, channel_id, name, bot_user_id, created_at, updated_at) \
         VALUES ($1, $2, 'general', 'U-bot', now(), now())",
    )
    .bind(&home_team)
    .bind(f.name("homechan"))
    .execute(&f.pool)
    .await
    .unwrap();
    let delegated_token = sandbox_token(
        JWT_SECRET,
        &sandbox_claims(
            &oid("prx", dm_proxy_id),
            &dm_sandbox_name,
            &oid("prn", dm_pid),
            time::OffsetDateTime::now_utc().unix_timestamp(),
        ),
    );

    // Seed four parent sessions scoped by `f.unique`:
    // - board_a (1 event)
    // - board_b (11 events + peers/waits)
    // - board_c & board_d (0 events + 1 spawned peer each, testing composite cursor traversal)
    // - non_slack_parent (0 events + 1 spawned peer, NOT a Slack thread -> excluded from swarm boards)
    let board_a = format!("slack:C{}A:1796123456.000100", f.unique);
    let board_b = format!("slack:C{}B:1796123457.000200", f.unique);
    let board_c = format!("slack:C{}C:1796123458.000300", f.unique);
    let board_d = format!("slack:C{}D:1796123459.000400", f.unique);
    let non_slack_parent = format!("discord:D{}:1796123460", f.unique);
    for board in [&board_a, &board_b, &board_c, &board_d, &non_slack_parent] {
        sqlx::query(
            "INSERT INTO sessions (thread_key, iron_control_principal, harness_type, status) \
             VALUES ($1, $2, 'claudecode', 'executing')",
        )
        .bind(board)
        .bind(&principal)
        .execute(pool)
        .await
        .unwrap();
    }

    // Seed spawned peers on zero-event Slack boards (board_c, board_d) and non-Slack parent.
    for (parent, tag) in [
        (&board_c, "zero-c"),
        (&board_d, "zero-d"),
        (&non_slack_parent, "non-slack"),
    ] {
        let peer_key = format!("peer:{tag}-{}", f.unique);
        let exe_id = f.name(&format!("exe_{tag}"));
        sqlx::query(
            "INSERT INTO sessions (thread_key, iron_control_principal, harness_type, status, metadata) \
             VALUES ($1, $2, 'claudecode', 'executing', $3)",
        )
        .bind(&peer_key)
        .bind(&principal)
        .bind(json!({"peer": {"name": format!("worker-{tag}")}}))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO session_executions (execution_id, thread_key, status) \
             VALUES ($1, $2, 'running')",
        )
        .bind(&exe_id)
        .bind(&peer_key)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO session_peer_spawns \
             (principal, parent_thread_key, child_thread_key, idempotency_key, request_digest, \
              state, execution_id) \
             VALUES ($1, $2, $3, $4, 'digest', 'started', $5)",
        )
        .bind(&principal)
        .bind(parent)
        .bind(&peer_key)
        .bind(tag)
        .bind(&exe_id)
        .execute(pool)
        .await
        .unwrap();
    }

    // Seed peers on board_b:
    // - running peer (with a pre-completion wait that must NOT be counted as parked yet)
    // - completed peer with a current wait (counted as parked)
    // - failed peer with a leftover wait (must NOT be counted as active or parked)
    // - stopped peer
    let peer_run = format!("peer:run-{}", f.unique);
    let peer_park = format!("peer:park-{}", f.unique);
    let peer_fail = format!("peer:fail-{}", f.unique);
    let peer_stop = format!("peer:stop-{}", f.unique);
    let exe_run = f.name("exe_run");
    let exe_park = f.name("exe_park");
    let exe_fail = f.name("exe_fail");
    let exe_stop = f.name("exe_stop");
    for (peer_key, peer_name, exe_id, exe_status, stop_req) in [
        (&peer_run, "worker-alpha", &exe_run, "running", false),
        (&peer_park, "worker-beta", &exe_park, "completed", false),
        (&peer_fail, "worker-delta", &exe_fail, "failed", false),
        (&peer_stop, "worker-gamma", &exe_stop, "cancelled", true),
    ] {
        sqlx::query(
            "INSERT INTO sessions (thread_key, iron_control_principal, harness_type, status, metadata) \
             VALUES ($1, $2, 'claudecode', 'executing', $3)",
        )
        .bind(peer_key)
        .bind(&principal)
        .bind(json!({"peer": {"name": peer_name}}))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO session_executions (execution_id, thread_key, status) \
             VALUES ($1, $2, $3)",
        )
        .bind(exe_id)
        .bind(peer_key)
        .bind(exe_status)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO session_peer_spawns \
             (principal, parent_thread_key, child_thread_key, idempotency_key, request_digest, \
              state, execution_id, stop_requested) \
             VALUES ($1, $2, $3, $4, 'digest', 'started', $5, $6)",
        )
        .bind(&principal)
        .bind(&board_b)
        .bind(peer_key)
        .bind(peer_name)
        .bind(exe_id)
        .bind(stop_req)
        .execute(pool)
        .await
        .unwrap();
    }

    // Board A: 1 event (older).
    let board_a_id: i64 = sqlx::query_scalar(
        "INSERT INTO swarm_board_events (board, author, author_name, request_key, kind, item, message, slack_ts) \
         VALUES ($1, $1, 'coordinator', 'rk-a1', 'ADD', 'T0', 'Kickoff board A', '1796123456.000101') \
         RETURNING id",
    )
    .bind(&board_a)
    .fetch_one(pool)
    .await
    .unwrap();

    // Board B: 11 events exercising ADD, CLAIM, RELEASE, DONE, FAIL, HELP, VERIFIED, STATUS.
    let seed_events = [
        (
            "rk-1",
            "ADD",
            "OPEN_1",
            board_b.as_str(),
            "coordinator",
            "Unclaimed item",
            Some("1796.000001"),
        ),
        (
            "rk-2",
            "ADD",
            "CLAIMED_1",
            board_b.as_str(),
            "coordinator",
            "Add claimed item",
            Some("1796.000002"),
        ),
        (
            "rk-3",
            "CLAIM",
            "CLAIMED_1",
            peer_run.as_str(),
            "worker-alpha",
            "Taking CLAIMED_1",
            Some("1796.000003"),
        ),
        (
            "rk-4",
            "STATUS",
            "CLAIMED_1",
            peer_run.as_str(),
            "worker-alpha",
            "Working https://example.test/pr/42",
            None,
        ),
        (
            "rk-5",
            "ADD",
            "REL_1",
            board_b.as_str(),
            "coordinator",
            "Add released item",
            Some("1796.000005"),
        ),
        (
            "rk-6",
            "CLAIM",
            "REL_1",
            peer_run.as_str(),
            "worker-alpha",
            "Taking REL_1",
            Some("1796.000006"),
        ),
        (
            "rk-7",
            "RELEASE",
            "REL_1",
            peer_run.as_str(),
            "worker-alpha",
            "Releasing REL_1",
            Some("1796.000007"),
        ),
        (
            "rk-8",
            "CLAIM",
            "DONE_1",
            peer_park.as_str(),
            "worker-beta",
            "Taking DONE_1",
            Some("1796.000008"),
        ),
        (
            "rk-9",
            "DONE",
            "DONE_1",
            peer_park.as_str(),
            "worker-beta",
            "Finished DONE_1",
            Some("1796.000009"),
        ),
        (
            "rk-10",
            "FAIL",
            "FAIL_1",
            peer_stop.as_str(),
            "worker-gamma",
            "Failed FAIL_1",
            Some("1796.000010"),
        ),
        (
            "rk-11",
            "HELP",
            "HELP_1",
            peer_run.as_str(),
            "worker-alpha",
            "Need help on HELP_1",
            Some("1796.000011"),
        ),
    ];
    let mut board_b_ids = Vec::new();
    for (rk, kind, item, author, author_name, message, slack_ts) in seed_events {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO swarm_board_events \
             (board, author, author_name, request_key, kind, item, message, slack_ts) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
        )
        .bind(&board_b)
        .bind(author)
        .bind(author_name)
        .bind(rk)
        .bind(kind)
        .bind(item)
        .bind(message)
        .bind(slack_ts)
        .fetch_one(pool)
        .await
        .unwrap();
        board_b_ids.push(id);
    }

    // Register waits on board_b:
    // - peer_park (completed) -> active parked wait
    // - peer_run (still running) -> not yet parked
    // - peer_fail (failed) -> stale wait, must not count as parked
    for (exe_id, peer_key, kind, item) in [
        (&exe_park, &peer_park, "VERIFIED", "DONE_1"),
        (&exe_run, &peer_run, "DONE", "CLAIMED_1"),
        (&exe_fail, &peer_fail, "HELP", "FAIL_1"),
    ] {
        sqlx::query(
            "INSERT INTO swarm_board_waits (execution_id, peer, board, after_id, kind, item) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(exe_id)
        .bind(peer_key)
        .bind(&board_b)
        .bind(board_b_ids[8])
        .bind(kind)
        .bind(item)
        .execute(pool)
        .await
        .unwrap();
    }

    // --- AC1: Auth matrix on both surfaces ---
    let encoded_b = urlencoding::encode(&board_b);
    let console_list_path = format!("/api/v1/console/swarm_boards?q={}", f.unique);
    let bearer_list_path = format!("/api/v1/swarm_boards?q={}", f.unique);
    let console_detail_encoded = format!("/api/v1/console/swarm_boards/{encoded_b}");
    let bearer_detail_encoded = format!("/api/v1/swarm_boards/{encoded_b}");
    let bearer_detail_raw = format!("/api/v1/swarm_boards/{board_b}");

    // Unauthenticated rejected on both.
    assert_eq!(
        send(
            &app,
            request(Method::GET, &console_list_path, &[], Body::empty())
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &app,
            request(Method::GET, &bearer_list_path, &[], Body::empty())
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // Non-admin ConsoleUser cookie rejected on Console surface; non-admin API key rejected on Bearer surface.
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &console_list_path,
                &[("cookie", &member_cookie)],
                Body::empty()
            )
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &bearer_list_path,
                &[("authorization", &format!("Bearer {member_key}"))],
                Body::empty()
            )
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Sandbox token (even with swarm.board capability) rejected on both surfaces.
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &console_detail_encoded,
                &[("authorization", &format!("Bearer {sbx_token}"))],
                Body::empty()
            )
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &bearer_detail_encoded,
                &[("authorization", &format!("Bearer {sbx_token}"))],
                Body::empty()
            )
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Valid delegated admin sandbox token authenticates on `/me` (with nav.swarm_boards=false)
    // yet is rejected (403) on both Console and Bearer swarm board endpoints.
    let delegated_me = json_body(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/console/me",
                &[("authorization", &format!("Bearer {delegated_token}"))],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(delegated_me["data"]["auth_method"], "sandbox");
    assert_eq!(delegated_me["data"]["nav"]["settings"], true);
    assert_eq!(delegated_me["data"]["nav"]["swarm_boards"], false);
    for path in [
        &console_list_path,
        &console_detail_encoded,
        &bearer_list_path,
        &bearer_detail_encoded,
    ] {
        assert_eq!(
            send(
                &app,
                request(
                    Method::GET,
                    path,
                    &[("authorization", &format!("Bearer {delegated_token}"))],
                    Body::empty(),
                ),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
            "delegated sandbox token must be rejected on {path}"
        );
    }

    // Cross-surface credential isolation: API key cannot call console surface; cookie cannot call bearer surface.
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &console_list_path,
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty()
            )
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &bearer_list_path,
                &[("cookie", &admin_cookie)],
                Body::empty()
            )
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // `/me` exposes `nav.swarm_boards` for admins only.
    let admin_me = json_body(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/console/me",
                &[("cookie", &admin_cookie)],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(admin_me["data"]["nav"]["swarm_boards"], true);
    let member_me = json_body(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/console/me",
                &[("cookie", &member_cookie)],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(member_me["data"]["nav"]["swarm_boards"], false);

    // --- AC1: Schema parity between ConsoleAdmin and OperatorApi ---
    let console_list_resp = send(
        &app,
        request(
            Method::GET,
            &console_list_path,
            &[("cookie", &admin_cookie)],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(console_list_resp.status(), StatusCode::OK);
    assert_eq!(
        console_list_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let console_list = json_body(console_list_resp).await;

    let bearer_list_resp = send(
        &app,
        request(
            Method::GET,
            &bearer_list_path,
            &[("authorization", &format!("Bearer {admin_key}"))],
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(bearer_list_resp.status(), StatusCode::OK);
    let bearer_list = json_body(bearer_list_resp).await;
    assert_eq!(console_list, bearer_list);

    // Boards ordered by last_event_id desc, board asc (board_b -> board_a -> board_c -> board_d).
    // non_slack_parent is excluded because peer-only discovery requires a valid Slack thread.
    let boards = bearer_list["data"].as_array().unwrap();
    assert_eq!(boards.len(), 4);
    assert_eq!(boards[0]["board"], board_b);
    assert_eq!(boards[0]["slack"]["channel"], format!("C{}B", f.unique));
    assert_eq!(boards[0]["slack"]["thread_ts"], "1796123457.000200");
    assert_eq!(
        boards[0]["slack"]["url"],
        format!(
            "https://slack.com/archives/C{}B/p1796123457000200",
            f.unique
        )
    );
    assert_eq!(boards[0]["event_count"], 11);
    assert_eq!(boards[0]["last_event_id"], *board_b_ids.last().unwrap());
    assert_eq!(
        boards[0]["item_counts"],
        json!({
            "total": 6, "open": 2, "claimed": 1, "done": 1, "failed": 1, "help": 1
        })
    );
    assert_eq!(
        boards[0]["peer_counts"],
        json!({
            "total": 4, "active": 1, "parked": 1, "stopped": 1
        })
    );
    assert_eq!(boards[1]["board"], board_a);
    assert_eq!(boards[1]["last_event_id"], board_a_id);
    assert_eq!(boards[2]["board"], board_c);
    assert_eq!(boards[2]["event_count"], 0);
    assert_eq!(boards[2]["last_event_id"], 0);
    assert_eq!(boards[2]["last_event"], Value::Null);
    assert_eq!(
        boards[2]["peer_counts"],
        json!({
            "total": 1, "active": 1, "parked": 0, "stopped": 0
        })
    );
    assert_eq!(boards[3]["board"], board_d);
    assert_eq!(boards[3]["event_count"], 0);

    // Non-Slack peer-only parent returns 404 on detail.
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &format!(
                    "/api/v1/swarm_boards/{}",
                    urlencoding::encode(&non_slack_parent)
                ),
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            ),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // Zero-event Slack board with spawned peers resolves on detail.
    let board_c_detail = json_body(
        send(
            &app,
            request(
                Method::GET,
                &format!("/api/v1/swarm_boards/{}", urlencoding::encode(&board_c)),
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(board_c_detail["data"]["event_count"], 0);
    assert_eq!(board_c_detail["data"]["peers"].as_array().unwrap().len(), 1);

    // Composite keyset cursor (before_event_id + before_board) traverses all 4 boards
    // including the boundary between two zero-event boards (board_c -> board_d) with limit=1.
    let mut visited_boards = Vec::new();
    let mut next_event_id: Option<i64> = None;
    let mut next_board: Option<String> = None;
    loop {
        let uri = match (next_event_id, &next_board) {
            (Some(eid), Some(b)) => format!(
                "{bearer_list_path}&limit=1&before_event_id={eid}&before_board={}",
                urlencoding::encode(b)
            ),
            _ => format!("{bearer_list_path}&limit=1"),
        };
        let page_json = json_body(
            send(
                &app,
                request(
                    Method::GET,
                    &uri,
                    &[("authorization", &format!("Bearer {admin_key}"))],
                    Body::empty(),
                ),
            )
            .await,
        )
        .await;
        let rows = page_json["data"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        visited_boards.push(rows[0]["board"].as_str().unwrap().to_owned());
        if !page_json["meta"]["has_more"].as_bool().unwrap() {
            assert_eq!(page_json["meta"]["next_before_event_id"], Value::Null);
            assert_eq!(page_json["meta"]["next_before_board"], Value::Null);
            break;
        }
        next_event_id = Some(
            page_json["meta"]["next_before_event_id"]
                .as_i64()
                .expect("has_more implies next_before_event_id"),
        );
        next_board = Some(
            page_json["meta"]["next_before_board"]
                .as_str()
                .expect("has_more implies next_before_board")
                .to_owned(),
        );
    }
    assert_eq!(
        visited_boards,
        vec![
            board_b.clone(),
            board_a.clone(),
            board_c.clone(),
            board_d.clone()
        ]
    );

    // Detail parity: ConsoleAdmin encoded == OperatorApi encoded == OperatorApi raw colons.
    let console_detail = json_body(
        send(
            &app,
            request(
                Method::GET,
                &console_detail_encoded,
                &[("cookie", &admin_cookie)],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    let bearer_detail = json_body(
        send(
            &app,
            request(
                Method::GET,
                &bearer_detail_encoded,
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    let bearer_detail_raw_json = json_body(
        send(
            &app,
            request(
                Method::GET,
                &bearer_detail_raw,
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(console_detail, bearer_detail);
    assert_eq!(bearer_detail, bearer_detail_raw_json);

    // --- AC2: Derived items, peers, waits ---
    let data = &bearer_detail["data"];
    assert_eq!(data["event_count"], 11);
    assert_eq!(data["items"].as_array().unwrap().len(), 6);
    let item_by_name = |name: &str| {
        data["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["item"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(item_by_name("OPEN_1")["status"], "open");
    assert_eq!(item_by_name("CLAIMED_1")["status"], "claimed");
    assert_eq!(item_by_name("CLAIMED_1")["owner"], peer_run);
    assert_eq!(item_by_name("CLAIMED_1")["owner_name"], "worker-alpha");
    assert_eq!(
        item_by_name("CLAIMED_1")["last_message"],
        "Working https://example.test/pr/42"
    );
    assert_eq!(item_by_name("REL_1")["status"], "open");
    assert_eq!(item_by_name("REL_1")["owner"], Value::Null);
    assert_eq!(item_by_name("DONE_1")["status"], "done");
    assert_eq!(item_by_name("FAIL_1")["status"], "failed");
    assert_eq!(item_by_name("HELP_1")["status"], "help");

    let peers = data["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 4);
    assert_eq!(peers[0]["derived_state"], "running");
    assert_eq!(peers[0]["wait"], Value::Null);
    assert_eq!(peers[1]["derived_state"], "parked");
    assert_eq!(peers[1]["wait"]["kind"], "VERIFIED");
    assert_eq!(peers[1]["wait"]["item"], "DONE_1");
    assert_eq!(peers[1]["wait"]["after_id"], board_b_ids[8]);
    assert_eq!(peers[2]["derived_state"], "failed");
    assert_eq!(peers[2]["wait"], Value::Null);
    assert_eq!(peers[3]["derived_state"], "stopped");
    assert_eq!(data["waits"].as_array().unwrap().len(), 1);
    assert_eq!(
        data["peer_counts"],
        json!({
            "total": 4, "active": 1, "parked": 1, "stopped": 1
        })
    );

    // --- AC2: Multi-page dreamer dump via after_id + next_after_id ---
    let mut after_id = 0_i64;
    let mut dumped_ids = Vec::new();
    let mut pages = 0;
    loop {
        let page_resp = json_body(
            send(
                &app,
                request(
                    Method::GET,
                    &format!("{bearer_detail_encoded}?after_id={after_id}&limit=3"),
                    &[("authorization", &format!("Bearer {admin_key}"))],
                    Body::empty(),
                ),
            )
            .await,
        )
        .await;
        pages += 1;
        for ev in page_resp["data"]["events"].as_array().unwrap() {
            dumped_ids.push(ev["id"].as_i64().unwrap());
        }
        let has_more = page_resp["data"]["page"]["has_more"].as_bool().unwrap();
        let next = page_resp["data"]["page"]["next_after_id"].as_i64();
        if !has_more {
            after_id = next.unwrap();
            break;
        }
        after_id = next.expect("has_more implies next_after_id");
    }
    assert_eq!(pages, 4); // 11 events with limit=3 -> 3+3+3+2
    assert_eq!(dumped_ids, board_b_ids);

    // Incremental tail after the last event returns empty + null next_after_id.
    let tail_resp = json_body(
        send(
            &app,
            request(
                Method::GET,
                &format!("{bearer_detail_encoded}?after_id={after_id}&limit=3"),
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(tail_resp["data"]["events"], json!([]));
    assert_eq!(tail_resp["data"]["page"]["has_more"], false);
    assert_eq!(tail_resp["data"]["page"]["next_after_id"], Value::Null);

    // Filtering by kind and item filters events while preserving full board items.
    let filtered = json_body(
        send(
            &app,
            request(
                Method::GET,
                &format!("{bearer_detail_encoded}?kind=CLAIM&item=CLAIMED_1"),
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            ),
        )
        .await,
    )
    .await;
    let filtered_events = filtered["data"]["events"].as_array().unwrap();
    assert_eq!(filtered_events.len(), 1);
    assert_eq!(filtered_events[0]["id"], board_b_ids[2]);
    assert_eq!(filtered["data"]["items"].as_array().unwrap().len(), 6);

    // Missing board -> 404; invalid params -> 400.
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &format!("/api/v1/swarm_boards/slack:missing-{}", f.unique),
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            )
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &app,
            request(
                Method::GET,
                &format!("{bearer_detail_encoded}?kind=NOPE"),
                &[("authorization", &format!("Bearer {admin_key}"))],
                Body::empty(),
            )
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
}
