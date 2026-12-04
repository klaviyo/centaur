//! Console schema migration and bootstrap, each against a scratch database.
//!
//! Set `CONSOLE_DB_TEST_DATABASE_URL` to any database on a server where that
//! role may create databases. Each test creates and drops its own.

use centaur_console_db::{
    Bootstrap, InitialAdmin, SYSTEM_USER_EMAIL, SetupError, bootstrap_initial_admin, migrate,
    rails_versions, system_user_id,
};
use sqlx::{
    Connection, Executor, PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

mod common;

const BASELINE: &str = include_str!("../migrations/0001_baseline.sql");

/// A database created for one test and dropped with it.
struct Scratch {
    server: PgConnectOptions,
    name: String,
    pool: PgPool,
}

impl Scratch {
    async fn new() -> Option<Self> {
        let pool = common::database().await?;
        let server = pool.connect_options().as_ref().clone();
        let name = format!("console_migrate_{:016x}", rand::random::<u64>());
        let mut admin = PgConnection::connect_with(&server).await.unwrap();
        admin
            .execute(format!("CREATE DATABASE {name} TEMPLATE template0").as_str())
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(server.clone().database(&name))
            .await
            .unwrap();
        Some(Self { server, name, pool })
    }

    /// The schema exactly as the retired Rails Console left it: the baseline,
    /// without sqlx's table.
    async fn load_rails_schema(&self) {
        self.pool.execute(BASELINE).await.unwrap();
    }

    async fn drop(self) {
        self.pool.close().await;
        let mut admin = PgConnection::connect_with(&self.server).await.unwrap();
        admin
            .execute(format!("DROP DATABASE {} WITH (FORCE)", self.name).as_str())
            .await
            .unwrap();
    }
}

async fn baseline_recorded(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 1)")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn migrates_an_empty_database() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    migrate(&db.pool).await.unwrap();
    assert!(baseline_recorded(&db.pool).await);
    // The retired Rails Console's bookkeeping says it is current, so a rollback
    // to a chart that runs `db:prepare` migrates nothing rather than loading the
    // schema dump.
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(recorded, rails_versions().len() as i64);
    migrate(&db.pool).await.unwrap();
    db.drop().await;
}

#[tokio::test]
async fn adopts_a_schema_rails_migrated() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    db.load_rails_schema().await;
    sqlx::query(
        "INSERT INTO users (email, status, created_at, updated_at) \
         VALUES ('existing@example.com', 'active', now(), now())",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    migrate(&db.pool).await.unwrap();
    assert!(baseline_recorded(&db.pool).await);
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(users, 1);
    db.drop().await;
}

/// The indexes and foreign keys of `skill_readers`, by name.
async fn skill_readers_schema(pool: &PgPool) -> (Vec<String>, Vec<String>) {
    let indexes = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes WHERE tablename = 'skill_readers' ORDER BY indexname",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let constraints = sqlx::query_scalar(
        "SELECT conname FROM pg_constraint \
         WHERE conrelid = 'public.skill_readers'::regclass AND contype = 'f' ORDER BY conname",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    (indexes, constraints)
}

#[tokio::test]
async fn creates_skill_readers_on_a_fresh_database() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    migrate(&db.pool).await.unwrap();
    let (indexes, constraints) = skill_readers_schema(&db.pool).await;
    assert_eq!(
        indexes,
        [
            "index_skill_readers_on_skill_id",
            "index_skill_readers_on_skill_id_and_user_id",
            "index_skill_readers_on_user_id",
            "skill_readers_pkey",
        ]
    );
    assert_eq!(constraints, ["fk_rails_18b8386bf8", "fk_rails_b8d6e088c1"]);
    db.drop().await;
}

#[tokio::test]
async fn adopts_the_fork_skill_readers_table_keeping_its_rows() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    db.load_rails_schema().await;
    // What the fork's Rails migration 20261027183903 built in production.
    db.pool
        .execute(
            "CREATE TABLE skill_readers (id bigserial PRIMARY KEY, \
                 created_at timestamp(6) NOT NULL, skill_id bigint NOT NULL, \
                 updated_at timestamp(6) NOT NULL, user_id bigint NOT NULL); \
             CREATE INDEX index_skill_readers_on_skill_id ON skill_readers (skill_id); \
             CREATE UNIQUE INDEX index_skill_readers_on_skill_id_and_user_id \
                 ON skill_readers (skill_id, user_id); \
             CREATE INDEX index_skill_readers_on_user_id ON skill_readers (user_id); \
             ALTER TABLE skill_readers ADD CONSTRAINT fk_rails_18b8386bf8 \
                 FOREIGN KEY (skill_id) REFERENCES skills(id) ON DELETE CASCADE; \
             ALTER TABLE skill_readers ADD CONSTRAINT fk_rails_b8d6e088c1 \
                 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE; \
             INSERT INTO schema_migrations (version) VALUES ('20261027183903');",
        )
        .await
        .unwrap();
    let user: i64 = sqlx::query_scalar(
        "INSERT INTO users (email, status, created_at, updated_at) \
         VALUES ('owner@example.com', 'active', now(), now()) RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let skill: i64 = sqlx::query_scalar(
        "INSERT INTO skills (user_id, name, description, content, visibility, lock_version, \
             created_at, updated_at) \
         VALUES ($1, 'kept', 'd', 'c', 'private', 0, now(), now()) RETURNING id",
    )
    .bind(user)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO skill_readers (skill_id, user_id, created_at, updated_at) \
         VALUES ($1, $2, now(), now())",
    )
    .bind(skill)
    .bind(user)
    .execute(&db.pool)
    .await
    .unwrap();

    migrate(&db.pool).await.unwrap();
    migrate(&db.pool).await.unwrap();
    assert!(baseline_recorded(&db.pool).await);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM skill_readers")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    let (indexes, constraints) = skill_readers_schema(&db.pool).await;
    assert_eq!(indexes.len(), 4);
    assert_eq!(constraints.len(), 2);
    db.drop().await;
}

#[tokio::test]
async fn session_oauth_backfills_one_grant_per_legacy_refresh_token() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    db.load_rails_schema().await;
    db.pool
        .execute(
            "INSERT INTO users (id, email, status, created_at, updated_at) \
                 VALUES (1, 'owner@example.com', 'active', now(), now()); \
             INSERT INTO principals (id, foreign_id, name, kind, labels, created_by_id, \
                 created_at, updated_at) \
                 VALUES (1, 'console-user-owner', 'Owner', 'console_user', '{}', 1, now(), now()); \
             INSERT INTO mcp_oauth_clients (id, name, redirect_uris, grant_types, response_types, \
                 scopes, created_at, updated_at) VALUES \
                 (1, 'tools', '[\"https://a.example.test/cb\"]', '[]', '[]', '[\"mcp:tools\"]', \
                  now(), now()), \
                 (2, 'stale', '[\"https://b.example.test/cb\"]', '[]', '[]', \
                  '[\"mcp:tools\", \"sessions:write\"]', now(), now()); \
             INSERT INTO mcp_oauth_refresh_tokens (id, mcp_oauth_client_id, user_id, principal_id, \
                 resource, scopes, token_hash, expires_at, revoked_at, created_at, updated_at) VALUES \
                 (5, 1, 1, 1, 'https://a.example.test/mcp', '[\"mcp:tools\"]', 'h5', \
                  now() + interval '1 day', NULL, now(), now()), \
                 (7, 1, 1, 1, 'https://a.example.test/mcp', '[\"mcp:tools\"]', 'h7', \
                  now() + interval '1 day', now(), now(), now()), \
                 (9, 2, 1, 1, 'https://b.example.test/api/session', '[\"sessions:write\"]', 'h9', \
                  now() + interval '1 day', NULL, now(), now());",
        )
        .await
        .unwrap();

    migrate(&db.pool).await.unwrap();

    // Every token got its own grant, sharing its id; the sequence moved past.
    let tokens: Vec<(i64, i64, Option<String>)> = sqlx::query_as(
        "SELECT id, mcp_oauth_grant_id, revoked_reason FROM mcp_oauth_refresh_tokens ORDER BY id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        tokens,
        [
            (5, 5, None),
            (7, 7, Some("legacy".to_owned())),
            (9, 9, Some("grant_revoked".to_owned())),
        ]
    );
    let grants: Vec<(i64, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, revoked_reason, expires_at IS NULL FROM mcp_oauth_grants ORDER BY id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        grants,
        [
            (5, None, true),
            (7, Some("legacy".to_owned()), true),
            (9, Some("legacy".to_owned()), true),
        ]
    );
    let next: i64 = sqlx::query_scalar(
        "INSERT INTO mcp_oauth_grants (mcp_oauth_client_id, user_id, principal_id, resource, \
             created_at, updated_at) VALUES (1, 1, 1, 'r', now(), now()) RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(next, 10);

    // The column stays nullable through the rollout: an api-rs pod still on
    // the previous release inserts refresh tokens without a grant.
    db.pool
        .execute(
            "INSERT INTO mcp_oauth_refresh_tokens (mcp_oauth_client_id, user_id, principal_id, \
                 resource, scopes, token_hash, expires_at, created_at, updated_at) VALUES \
                 (1, 1, 1, 'https://a.example.test/mcp', '[\"mcp:tools\"]', 'h-old-pod', \
                  now() + interval '90 days', now(), now())",
        )
        .await
        .expect("a pre-grant refresh token insert still succeeds");
    let orphan: Option<i64> = sqlx::query_scalar(
        "SELECT mcp_oauth_grant_id FROM mcp_oauth_refresh_tokens WHERE token_hash = 'h-old-pod'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(orphan, None);

    // A dynamic client keeps no session scope, and existing clients default to
    // public dynamic registrations.
    let clients: Vec<(i64, serde_json::Value, String, String)> = sqlx::query_as(
        "SELECT id, scopes, token_endpoint_auth_method, registration_source \
         FROM mcp_oauth_clients ORDER BY id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        clients,
        [
            (
                1,
                serde_json::json!(["mcp:tools"]),
                "none".to_owned(),
                "dynamic".to_owned()
            ),
            (
                2,
                serde_json::json!(["mcp:tools"]),
                "none".to_owned(),
                "dynamic".to_owned()
            ),
        ]
    );
    db.drop().await;
}

#[tokio::test]
async fn refuses_a_schema_rails_left_behind() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    db.load_rails_schema().await;
    let last = rails_versions().into_iter().next_back().unwrap();
    sqlx::query("DELETE FROM schema_migrations WHERE version = $1")
        .bind(last)
        .execute(&db.pool)
        .await
        .unwrap();
    let error = migrate(&db.pool).await.unwrap_err();
    assert!(
        matches!(&error, SetupError::Schema(message) if message.contains(last)),
        "{error}"
    );
    db.drop().await;
}

#[tokio::test]
async fn refuses_rails_migrations_the_baseline_lacks() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    db.load_rails_schema().await;
    sqlx::query("INSERT INTO schema_migrations (version) VALUES ('29991231000000')")
        .execute(&db.pool)
        .await
        .unwrap();
    let error = migrate(&db.pool).await.unwrap_err();
    assert!(
        matches!(&error, SetupError::Schema(message) if message.contains("29991231000000")),
        "{error}"
    );
    db.drop().await;
}

#[tokio::test]
async fn refuses_tables_without_history() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    db.pool
        .execute("CREATE TABLE users (id bigint)")
        .await
        .unwrap();
    assert!(matches!(
        migrate(&db.pool).await.unwrap_err(),
        SetupError::Schema(_)
    ));
    db.drop().await;
}

#[tokio::test]
async fn concurrent_migrations_apply_once() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    db.load_rails_schema().await;
    let (first, second) = tokio::join!(migrate(&db.pool), migrate(&db.pool));
    first.unwrap();
    second.unwrap();
    assert!(baseline_recorded(&db.pool).await);
    db.drop().await;
}

fn admin() -> InitialAdmin {
    InitialAdmin {
        email: " Admin@Example.com ".to_owned(),
        password: "correct horse battery".to_owned(),
    }
}

#[tokio::test]
async fn bootstraps_the_initial_admin_once() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    migrate(&db.pool).await.unwrap();
    let Bootstrap::Created { user_id } = bootstrap_initial_admin(&db.pool, &admin()).await.unwrap()
    else {
        panic!("expected a new admin");
    };
    let (email, status, is_admin, digest): (String, String, bool, String) =
        sqlx::query_as("SELECT email, status, admin, password_digest FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(email, "admin@example.com");
    assert_eq!(status, "active");
    assert!(is_admin);
    assert!(digest.starts_with("$2a$"));
    assert!(bcrypt::verify("correct horse battery", &digest).unwrap());
    // Operators create API keys from the Console; the bootstrap makes none.
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM api_keys")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(keys, 0);
    let (assign_by_default, labels): (bool, serde_json::Value) =
        sqlx::query_as("SELECT assign_by_default, labels FROM roles WHERE foreign_id = 'infra'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(assign_by_default);
    assert_eq!(labels, serde_json::json!({"managed-by": "centaur"}));

    assert_eq!(
        bootstrap_initial_admin(&db.pool, &admin()).await.unwrap(),
        Bootstrap::Existing
    );
    db.drop().await;
}

#[tokio::test]
async fn bootstrap_rejects_unusable_settings() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    migrate(&db.pool).await.unwrap();
    let mut short = admin();
    short.password = "short".to_owned();
    let mut bad_email = admin();
    bad_email.email = "not an email".to_owned();
    let mut no_password = admin();
    no_password.password.clear();
    for settings in [short, bad_email, no_password] {
        assert!(matches!(
            bootstrap_initial_admin(&db.pool, &settings).await,
            Err(SetupError::Bootstrap(_))
        ));
    }
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
    db.drop().await;
}

#[tokio::test]
async fn the_system_user_is_created_once_and_does_not_block_bootstrap() {
    let Some(db) = Scratch::new().await else {
        return;
    };
    migrate(&db.pool).await.unwrap();
    let (first, second) = tokio::join!(system_user_id(&db.pool), system_user_id(&db.pool));
    let id = first.unwrap();
    assert_eq!(second.unwrap(), id);
    assert_eq!(system_user_id(&db.pool).await.unwrap(), id);
    let (email, status, is_admin, digest): (String, String, bool, Option<String>) =
        sqlx::query_as("SELECT email, status, admin, password_digest FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(email, SYSTEM_USER_EMAIL);
    assert_eq!(status, "active");
    assert!(!is_admin);
    assert_eq!(digest, None);

    // The system user is not an operator: the initial admin is still created,
    // and cannot take the reserved email.
    let mut reserved = admin();
    reserved.email = SYSTEM_USER_EMAIL.to_uppercase();
    assert!(matches!(
        bootstrap_initial_admin(&db.pool, &reserved).await,
        Err(SetupError::Bootstrap(_))
    ));
    assert!(matches!(
        bootstrap_initial_admin(&db.pool, &admin()).await.unwrap(),
        Bootstrap::Created { .. }
    ));

    // A system user that somehow got a password is refused, not written as.
    sqlx::query("UPDATE users SET password_digest = 'x' WHERE id = $1")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(system_user_id(&db.pool).await.is_err());
    db.drop().await;
}
