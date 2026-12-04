//! DB-backed tests for session OAuth's schema and data access: confidential
//! client constraints, grants, refresh-token rotation with replay detection,
//! and the live grant check api-rs runs.
//!
//! Set `CONSOLE_DB_TEST_DATABASE_URL` to a database migrated with
//! `cargo run -p centaur-console-db --example migrate -- <url>`. Each test
//! inserts uniquely named rows, so tests can share one database and run in
//! parallel.

use centaur_console_db::areas::admin::disable_user;
use centaur_console_db::areas::auth_pages::{
    ClientUpdate, CodeExchange, CodeExchangeOutcome, ConfidentialClientPatch, GrantFilter,
    NewConfidentialClient, NewGrant, NewMcpClient, RevokeReason, RotateOutcome,
    create_authorization_code, create_confidential_client, create_grant, create_mcp_client,
    create_refresh_token, delete_client, disable_client, enable_client,
    exchange_authorization_code, find_mcp_client_by_id, find_refresh_token_by_hash, grant_is_live,
    hash_token, list_grants, list_grants_for_user, mcp_grant_is_live, revoke_grant,
    rotate_client_secret, rotate_refresh_token, update_confidential_client,
};
use serde_json::json;
use sqlx::PgPool;

mod common;

use common::database;

fn unique() -> String {
    format!("{:016x}", rand::random::<u64>())
}

struct World {
    pool: PgPool,
    user: i64,
    principal: i64,
}

impl World {
    async fn new() -> Option<Self> {
        let pool = database().await?;
        let tag = unique();
        let user: i64 = sqlx::query_scalar(
            "INSERT INTO users (email, status, created_at, updated_at) \
             VALUES ($1, 'active', now(), now()) RETURNING id",
        )
        .bind(format!("oauth-{tag}@example.com"))
        .fetch_one(&pool)
        .await
        .unwrap();
        let principal: i64 = sqlx::query_scalar(
            "INSERT INTO principals (foreign_id, name, kind, console_user_id, labels, \
                 created_by_id, created_at, updated_at) \
             VALUES ($1, 'Principal', 'console_user', $2, '{}', $2, now(), now()) RETURNING id",
        )
        .bind(format!("console-user-oauth-{tag}"))
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        Some(Self {
            pool,
            user,
            principal,
        })
    }

    async fn confidential_client(&self, scopes: &[&str]) -> (i64, String) {
        let (client, secret) = create_confidential_client(
            &self.pool,
            &NewConfidentialClient {
                name: format!("bridge-{}", unique()),
                redirect_uris: vec!["https://bridge.example.test/cb".to_owned()],
                scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            },
            self.user,
        )
        .await
        .unwrap();
        (client.id, secret)
    }

    /// A session grant with one refresh token; returns the grant id and the
    /// token plaintext.
    async fn grant(&self, client_id: i64, max: Option<i64>, ttl: i64) -> (i64, String) {
        let scopes = vec!["sessions:read".to_owned()];
        let mut tx = self.pool.begin().await.unwrap();
        let grant = create_grant(
            &mut tx,
            &NewGrant {
                client_id,
                user_id: self.user,
                principal_id: self.principal,
                resource: "https://api.example.test/api/session",
                scopes: &scopes,
                max_lifetime_seconds: max,
            },
        )
        .await
        .unwrap();
        let (_, token) = create_refresh_token(&mut tx, grant, ttl).await.unwrap();
        tx.commit().await.unwrap();
        (grant, token)
    }

    async fn grant_reason(&self, grant: i64) -> Option<String> {
        sqlx::query_scalar("SELECT revoked_reason FROM mcp_oauth_grants WHERE id = $1")
            .bind(grant)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn live(&self, grant: i64, client: i64) -> bool {
        grant_is_live(&self.pool, grant, self.user, client, self.principal)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn the_schema_reserves_session_scopes_for_admin_confidential_clients() {
    let Some(world) = World::new().await else {
        return;
    };
    let insert = |scopes: serde_json::Value, method: &str, digest: Option<&str>, source: &str| {
        let pool = world.pool.clone();
        let (method, digest, source) = (
            method.to_owned(),
            digest.map(str::to_owned),
            source.to_owned(),
        );
        async move {
            sqlx::query(
                "INSERT INTO mcp_oauth_clients (name, redirect_uris, grant_types, response_types, \
                     scopes, token_endpoint_auth_method, client_secret_digest, \
                     registration_source, created_at, updated_at) \
                 VALUES ('c', '[]', '[]', '[]', $1, $2, $3, $4, now(), now())",
            )
            .bind(scopes)
            .bind(method)
            .bind(digest)
            .bind(source)
            .execute(&pool)
            .await
        }
    };
    let ok = insert(json!(["mcp:tools"]), "none", None, "dynamic").await;
    assert!(ok.is_ok(), "{ok:?}");
    let ok = insert(
        json!(["sessions:read", "sessions:write"]),
        "client_secret_basic",
        Some("digest"),
        "admin",
    )
    .await;
    assert!(ok.is_ok(), "{ok:?}");
    for (scopes, method, digest, source) in [
        // Session scopes on a public or dynamic client.
        (json!(["sessions:read"]), "none", None, "dynamic"),
        (json!(["sessions:write"]), "none", None, "admin"),
        (
            json!(["sessions:read"]),
            "client_secret_basic",
            Some("digest"),
            "dynamic",
        ),
        // The secret must match the authentication method.
        (json!(["mcp:tools"]), "none", Some("digest"), "dynamic"),
        (
            json!(["sessions:read"]),
            "client_secret_basic",
            None,
            "admin",
        ),
        // Unknown values.
        (
            json!(["mcp:tools"]),
            "client_secret_post",
            Some("digest"),
            "admin",
        ),
        (json!(["mcp:tools"]), "none", None, "imported"),
    ] {
        let error = insert(scopes.clone(), method, digest, source)
            .await
            .expect_err(&format!("{scopes} {method} {digest:?} {source}"));
        let code = error
            .as_database_error()
            .and_then(|error| error.code())
            .map(|code| code.into_owned());
        assert_eq!(code.as_deref(), Some("23514"), "{scopes} {method} {source}");
    }

    // Dynamic registration always writes a public client.
    let client = create_mcp_client(
        &world.pool,
        &NewMcpClient {
            name: "dcr".to_owned(),
            redirect_uris: vec!["https://dcr.example.test/cb".to_owned()],
            grant_types: vec![],
            response_types: vec![],
            scopes: vec!["mcp:tools".to_owned()],
            metadata: json!({}),
        },
    )
    .await
    .unwrap();
    assert!(!client.is_confidential());
    assert!(!client.may_hold_session_scopes());
}

#[tokio::test]
async fn confidential_clients_verify_their_secret_and_match_redirects_exactly() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client_id, secret) = world.confidential_client(&["sessions:read"]).await;
    assert!(secret.starts_with("mcpcs_"));
    assert_eq!(secret.len(), "mcpcs_".len() + 64);
    let client =
        centaur_console_db::areas::auth_pages::find_mcp_client_by_id(&world.pool, client_id)
            .await
            .unwrap()
            .unwrap();
    assert!(client.is_confidential());
    assert!(client.may_hold_session_scopes());
    assert_eq!(
        client.client_secret_digest.as_deref(),
        Some(hash_token(&secret).as_str())
    );
    assert!(client.verify_secret(&secret));
    assert!(!client.verify_secret("mcpcs_wrong"));
    assert!(!client.verify_secret(""));
    assert!(!format!("{client:?}").contains(&hash_token(&secret)));
    assert!(client.redirect_uri_allowed("https://bridge.example.test/cb"));
    for refused in [
        "https://bridge.example.test/cb/",
        "https://bridge.example.test/cb?x=1",
        "https://bridge.example.test/cb#",
        "https://user@bridge.example.test/cb",
        "http://bridge.example.test/cb",
        "http://localhost/cb",
    ] {
        assert!(!client.redirect_uri_allowed(refused), "{refused}");
    }

    let rotated = rotate_client_secret(&world.pool, client_id).await.unwrap();
    let client =
        centaur_console_db::areas::auth_pages::find_mcp_client_by_id(&world.pool, client_id)
            .await
            .unwrap()
            .unwrap();
    assert!(client.verify_secret(&rotated));
    assert!(!client.verify_secret(&secret));
}

#[tokio::test]
async fn rotation_keeps_the_grant_and_a_replay_revokes_the_family() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client, _) = world.confidential_client(&["sessions:read"]).await;
    let (grant, first) = world.grant(client, Some(3600), 600).await;
    assert!(world.live(grant, client).await);

    let presented = find_refresh_token_by_hash(&world.pool, &first)
        .await
        .unwrap()
        .unwrap();
    assert!(presented.usable());
    assert_eq!(presented.grant_id, grant);
    let RotateOutcome::Rotated {
        refresh_token: second,
    } = rotate_refresh_token(&world.pool, presented.id, 600)
        .await
        .unwrap()
    else {
        panic!("the first rotation succeeds");
    };
    let replacement = find_refresh_token_by_hash(&world.pool, &second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replacement.grant_id, grant);
    let replaced_by: Option<i64> =
        sqlx::query_scalar("SELECT replaced_by_id FROM mcp_oauth_refresh_tokens WHERE id = $1")
            .bind(presented.id)
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(replaced_by, Some(replacement.id));

    // The first token again is a replay: the grant and the second token die.
    assert_eq!(
        rotate_refresh_token(&world.pool, presented.id, 600)
            .await
            .unwrap(),
        RotateOutcome::Replayed { grant_id: grant }
    );
    assert_eq!(world.grant_reason(grant).await.as_deref(), Some("replay"));
    assert!(!world.live(grant, client).await);
    assert_eq!(
        rotate_refresh_token(&world.pool, replacement.id, 600)
            .await
            .unwrap(),
        RotateOutcome::Invalid
    );
    assert!(
        !find_refresh_token_by_hash(&world.pool, &second)
            .await
            .unwrap()
            .unwrap()
            .usable()
    );
}

#[tokio::test]
async fn concurrent_rotations_of_one_token_rotate_once_and_revoke_the_family() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client, _) = world.confidential_client(&["sessions:read"]).await;
    let (grant, token) = world.grant(client, Some(3600), 600).await;
    let id = find_refresh_token_by_hash(&world.pool, &token)
        .await
        .unwrap()
        .unwrap()
        .id;
    let (a, b) = tokio::join!(
        rotate_refresh_token(&world.pool, id, 600),
        rotate_refresh_token(&world.pool, id, 600),
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, RotateOutcome::Rotated { .. }))
            .count(),
        1,
        "{outcomes:?}"
    );
    assert!(
        outcomes.contains(&RotateOutcome::Replayed { grant_id: grant }),
        "{outcomes:?}"
    );
    assert_eq!(world.grant_reason(grant).await.as_deref(), Some("replay"));
    let live_tokens: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens \
         WHERE mcp_oauth_grant_id = $1 AND revoked_at IS NULL",
    )
    .bind(grant)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(live_tokens, 0);
}

#[tokio::test]
async fn refresh_tokens_never_outlive_the_grant_cap() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client, _) = world.confidential_client(&["sessions:read"]).await;
    // A 60-second grant caps a 14-day refresh token.
    let (grant, token) = world.grant(client, Some(60), 14 * 24 * 3600).await;
    let remaining: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM (expires_at - now()))::float8 \
         FROM mcp_oauth_refresh_tokens WHERE token_hash = $1",
    )
    .bind(hash_token(&token))
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert!(remaining <= 60.5, "{remaining}");
    let stored = find_refresh_token_by_hash(&world.pool, &token)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.grant_remaining_seconds.unwrap() <= 60);

    // Once the cap passes, the token neither rotates nor keeps the grant live.
    sqlx::query(
        "UPDATE mcp_oauth_grants SET expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(grant)
    .execute(&world.pool)
    .await
    .unwrap();
    assert_eq!(
        rotate_refresh_token(&world.pool, stored.id, 600)
            .await
            .unwrap(),
        RotateOutcome::Invalid
    );
    assert!(!world.live(grant, client).await);
    // An idle-expired token is just as dead.
    let (grant, token) = world.grant(client, Some(3600), 600).await;
    sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens SET expires_at = now() - interval '1 second' \
         WHERE token_hash = $1",
    )
    .bind(hash_token(&token))
    .execute(&world.pool)
    .await
    .unwrap();
    let stored = find_refresh_token_by_hash(&world.pool, &token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rotate_refresh_token(&world.pool, stored.id, 600)
            .await
            .unwrap(),
        RotateOutcome::Invalid
    );
    assert_eq!(world.grant_reason(grant).await, None);
}

#[tokio::test]
async fn grants_die_with_their_user_client_or_terms() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client, _) = world
        .confidential_client(&["sessions:read", "sessions:write"])
        .await;

    // Revoking by hand records who and why, once.
    let (grant, _) = world.grant(client, Some(3600), 600).await;
    assert_eq!(
        list_grants_for_user(&world.pool, world.user)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        revoke_grant(&world.pool, grant, RevokeReason::User, Some(world.user))
            .await
            .unwrap()
    );
    assert!(
        !revoke_grant(&world.pool, grant, RevokeReason::Admin, None)
            .await
            .unwrap()
    );
    assert_eq!(world.grant_reason(grant).await.as_deref(), Some("user"));
    assert!(
        list_grants_for_user(&world.pool, world.user)
            .await
            .unwrap()
            .is_empty()
    );
    let all = list_grants(
        &world.pool,
        &GrantFilter {
            user_id: Some(world.user),
            include_inactive: true,
            ..GrantFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(all.len(), 1);
    assert!(!all[0].live);
    assert!(all[0].high_privilege() == all[0].scopes.contains(&"sessions:write".to_owned()));

    // Changing the client's redirect URIs revokes its grants.
    let (grant, _) = world.grant(client, Some(3600), 600).await;
    let updated = update_confidential_client(
        &world.pool,
        client,
        &ConfidentialClientPatch {
            name: Some("renamed".to_owned()),
            redirect_uris: Some(vec!["https://bridge.example.test/other".to_owned()]),
            scopes: None,
        },
        world.user,
    )
    .await
    .unwrap();
    assert_eq!(
        updated,
        ClientUpdate::Updated {
            revoked_grant_ids: vec![grant]
        }
    );
    assert_eq!(
        world.grant_reason(grant).await.as_deref(),
        Some("redirect_uris_changed")
    );
    // A rename alone revokes nothing.
    let (grant, _) = world.grant(client, Some(3600), 600).await;
    let updated = update_confidential_client(
        &world.pool,
        client,
        &ConfidentialClientPatch {
            name: Some("renamed again".to_owned()),
            ..ConfidentialClientPatch::default()
        },
        world.user,
    )
    .await
    .unwrap();
    assert_eq!(
        updated,
        ClientUpdate::Updated {
            revoked_grant_ids: vec![]
        }
    );
    assert_eq!(world.grant_reason(grant).await, None);
    let stored = find_mcp_client_by_id(&world.pool, client)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.name, "renamed again");
    assert_eq!(stored.redirect_uris, ["https://bridge.example.test/other"]);

    // Disabling the client revokes and blocks; enabling does not resurrect.
    let revoked = disable_client(&world.pool, client, Some(world.user))
        .await
        .unwrap();
    assert_eq!(revoked, [grant]);
    assert_eq!(
        world.grant_reason(grant).await.as_deref(),
        Some("client_disabled")
    );
    enable_client(&world.pool, client).await.unwrap();
    assert!(!world.live(grant, client).await);

    // Disabling the user stamps `account_disabled`, and the live check also
    // refuses an inactive user directly.
    let (grant, _) = world.grant(client, Some(3600), 600).await;
    assert!(world.live(grant, client).await);
    sqlx::query("UPDATE users SET status = 'pending' WHERE id = $1")
        .bind(world.user)
        .execute(&world.pool)
        .await
        .unwrap();
    assert!(!world.live(grant, client).await);
    assert_eq!(
        disable_user(&world.pool, world.user).await.unwrap(),
        [grant]
    );
    assert_eq!(
        world.grant_reason(grant).await.as_deref(),
        Some("account_disabled")
    );

    // The live check names the exact user, client, and principal.
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1")
        .bind(world.user)
        .execute(&world.pool)
        .await
        .unwrap();
    let (grant, _) = world.grant(client, Some(3600), 600).await;
    assert!(world.live(grant, client).await);
    assert!(
        !grant_is_live(
            &world.pool,
            grant,
            world.user + 1_000_000,
            client,
            world.principal
        )
        .await
        .unwrap()
    );
    assert!(
        !grant_is_live(
            &world.pool,
            grant,
            world.user,
            client + 1_000_000,
            world.principal
        )
        .await
        .unwrap()
    );
    assert!(
        !grant_is_live(
            &world.pool,
            grant,
            world.user,
            client,
            world.principal + 1_000_000
        )
        .await
        .unwrap()
    );

    // Deleting the client removes everything it held.
    delete_client(&world.pool, client, Some(world.user))
        .await
        .unwrap();
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_grants WHERE mcp_oauth_client_id = $1")
            .bind(client)
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
}

impl World {
    /// An authorization code for `client` with the given redirect URI and
    /// scopes.
    async fn code(&self, client: i64, redirect_uri: &str, scopes: &[&str]) -> i64 {
        let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        let plaintext = create_authorization_code(
            &self.pool,
            client,
            self.user,
            self.principal,
            redirect_uri,
            "challenge",
            "https://api.example.test/api/session",
            &scopes,
        )
        .await
        .unwrap();
        sqlx::query_scalar("SELECT id FROM mcp_oauth_authorization_codes WHERE code_hash = $1")
            .bind(hash_token(&plaintext))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn exchange(&self, client: i64, code: i64) -> CodeExchangeOutcome {
        exchange_authorization_code(
            &self.pool,
            &CodeExchange {
                code_id: code,
                client_id: client,
                max_lifetime_seconds: Some(3600),
                refresh_ttl_seconds: 600,
            },
        )
        .await
        .unwrap()
    }

    async fn live_grants(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM mcp_oauth_grants WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(self.user)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

const CALLBACK: &str = "https://bridge.example.test/cb";

#[tokio::test]
async fn legacy_refresh_tokens_without_a_grant_still_insert_and_are_adopted_on_use() {
    let Some(world) = World::new().await else {
        return;
    };
    let client = create_mcp_client(
        &world.pool,
        &NewMcpClient {
            name: format!("tools-{}", unique()),
            redirect_uris: vec!["http://127.0.0.1:3000/cb".to_owned()],
            grant_types: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
            response_types: vec!["code".to_owned()],
            scopes: vec!["mcp:tools".to_owned()],
            metadata: json!({}),
        },
    )
    .await
    .unwrap();
    // The previous api-rs release's exact insert, which knows nothing of
    // grants, still succeeds while a rolling upgrade is in flight.
    let plaintext = format!("mcprt_legacy_{}", unique());
    let legacy_id: i64 = sqlx::query_scalar(
        "INSERT INTO mcp_oauth_refresh_tokens \
         (mcp_oauth_client_id, user_id, principal_id, resource, scopes, token_hash, \
          expires_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, \
          (now() + ($7 * interval '1 second')), now(), now()) RETURNING id",
    )
    .bind(client.id)
    .bind(world.user)
    .bind(world.principal)
    .bind("https://api.example.test/mcp")
    .bind(json!(["mcp:tools"]))
    .bind(hash_token(&plaintext))
    .bind(90_i64 * 24 * 3600)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    let nullable: String = sqlx::query_scalar(
        "SELECT is_nullable FROM information_schema.columns \
         WHERE table_name = 'mcp_oauth_refresh_tokens' AND column_name = 'mcp_oauth_grant_id'",
    )
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(nullable, "YES");

    // The current release finds it by adopting it into a grant of its own,
    // once, however many lookups race.
    let (first, second) = tokio::join!(
        find_refresh_token_by_hash(&world.pool, &plaintext),
        find_refresh_token_by_hash(&world.pool, &plaintext),
    );
    let first = first.unwrap().expect("the legacy token is found");
    let second = second.unwrap().expect("the legacy token is found");
    assert_eq!(first.id, legacy_id);
    assert_eq!(first.grant_id, second.grant_id);
    assert!(first.usable());
    assert_eq!(first.grant_expires_at, None);
    let grants: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_grants WHERE mcp_oauth_client_id = $1")
            .bind(client.id)
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(grants, 1);
    assert!(
        mcp_grant_is_live(
            &world.pool,
            first.grant_id,
            world.user,
            client.id,
            world.principal
        )
        .await
        .unwrap()
    );

    // It rotates like any other token in its new grant.
    let RotateOutcome::Rotated { refresh_token } = rotate_refresh_token(&world.pool, first.id, 600)
        .await
        .unwrap()
    else {
        panic!("the adopted token rotates");
    };
    let rotated = find_refresh_token_by_hash(&world.pool, &refresh_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated.grant_id, first.grant_id);
}

#[tokio::test]
async fn mcp_grants_are_live_until_revoked_for_any_client_kind() {
    let Some(world) = World::new().await else {
        return;
    };
    let client = create_mcp_client(
        &world.pool,
        &NewMcpClient {
            name: format!("tools-{}", unique()),
            redirect_uris: vec!["http://127.0.0.1:3000/cb".to_owned()],
            grant_types: vec!["authorization_code".to_owned()],
            response_types: vec!["code".to_owned()],
            scopes: vec!["mcp:tools".to_owned()],
            metadata: json!({}),
        },
    )
    .await
    .unwrap();
    let (grant, _) = world.grant(client.id, None, 600).await;
    let live = || mcp_grant_is_live(&world.pool, grant, world.user, client.id, world.principal);
    assert!(live().await.unwrap());
    // The session check additionally needs an admin confidential client.
    assert!(!world.live(grant, client.id).await);
    // Another user's or principal's claims never match.
    assert!(
        !mcp_grant_is_live(
            &world.pool,
            grant,
            world.user + 1_000_000,
            client.id,
            world.principal
        )
        .await
        .unwrap()
    );
    revoke_grant(&world.pool, grant, RevokeReason::Client, None)
        .await
        .unwrap();
    assert!(!live().await.unwrap());

    let (grant, _) = world.grant(client.id, None, 600).await;
    assert!(
        mcp_grant_is_live(&world.pool, grant, world.user, client.id, world.principal)
            .await
            .unwrap()
    );
    sqlx::query("UPDATE mcp_oauth_clients SET disabled_at = now() WHERE id = $1")
        .bind(client.id)
        .execute(&world.pool)
        .await
        .unwrap();
    assert!(
        !mcp_grant_is_live(&world.pool, grant, world.user, client.id, world.principal)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn code_exchange_rechecks_the_client_and_user_it_locks() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client, _) = world
        .confidential_client(&["sessions:read", "sessions:write"])
        .await;

    // A code for the client's current terms becomes a grant, once.
    let code = world.code(client, CALLBACK, &["sessions:read"]).await;
    let CodeExchangeOutcome::Issued {
        grant_id,
        grant_expires_at,
        ..
    } = world.exchange(client, code).await
    else {
        panic!("the code is exchanged");
    };
    assert!(world.live(grant_id, client).await);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let cap = grant_expires_at.expect("a session grant is capped");
    assert!((now + 3590..=now + 3610).contains(&cap), "{cap} vs {now}");
    assert_eq!(
        world.exchange(client, code).await,
        CodeExchangeOutcome::CodeUnusable
    );
    // Another client cannot exchange it either.
    let (other, _) = world.confidential_client(&["sessions:read"]).await;
    let code = world.code(client, CALLBACK, &["sessions:read"]).await;
    assert_eq!(
        world.exchange(other, code).await,
        CodeExchangeOutcome::CodeUnusable
    );

    // A pending code is refused once the client no longer covers it, even if
    // nothing spent the code: scopes narrowed, redirect URIs changed, or the
    // client disabled behind the code's back.
    for change in [
        "UPDATE mcp_oauth_clients SET scopes = '[\"sessions:read\"]' WHERE id = $1",
        "UPDATE mcp_oauth_clients SET redirect_uris = '[\"https://bridge.example.test/new\"]' \
         WHERE id = $1",
        "UPDATE mcp_oauth_clients SET disabled_at = now() WHERE id = $1",
    ] {
        let (client, _) = world
            .confidential_client(&["sessions:read", "sessions:write"])
            .await;
        let code = world
            .code(client, CALLBACK, &["sessions:read", "sessions:write"])
            .await;
        sqlx::query(change)
            .bind(client)
            .execute(&world.pool)
            .await
            .unwrap();
        let before = world.live_grants().await;
        assert_eq!(
            world.exchange(client, code).await,
            CodeExchangeOutcome::ClientChanged,
            "{change}"
        );
        assert_eq!(world.live_grants().await, before, "{change}");
        // The refused code is spent.
        assert_eq!(
            world.exchange(client, code).await,
            CodeExchangeOutcome::CodeUnusable,
            "{change}"
        );
    }

    // Editing the client's scopes or redirect URIs spends its pending codes.
    let code = world.code(client, CALLBACK, &["sessions:read"]).await;
    update_confidential_client(
        &world.pool,
        client,
        &ConfidentialClientPatch {
            scopes: Some(vec!["sessions:read".to_owned()]),
            ..ConfidentialClientPatch::default()
        },
        world.user,
    )
    .await
    .unwrap();
    assert_eq!(
        world.exchange(client, code).await,
        CodeExchangeOutcome::CodeUnusable
    );
    assert!(!world.live(grant_id, client).await);

    // An inactive user's code issues nothing.
    let code = world.code(client, CALLBACK, &["sessions:read"]).await;
    sqlx::query("UPDATE users SET status = 'pending' WHERE id = $1")
        .bind(world.user)
        .execute(&world.pool)
        .await
        .unwrap();
    assert_eq!(
        world.exchange(client, code).await,
        CodeExchangeOutcome::UserInactive
    );
    assert_eq!(world.live_grants().await, 0);
}

#[tokio::test]
async fn a_concurrent_account_disable_never_leaves_a_live_grant() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client, _) = world.confidential_client(&["sessions:read"]).await;
    let code = world.code(client, CALLBACK, &["sessions:read"]).await;

    // `disable_user` is in flight: it holds the user row it is disabling.
    let mut disabling = world.pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET status = 'disabled', updated_at = now() WHERE id = $1")
        .bind(world.user)
        .execute(&mut *disabling)
        .await
        .unwrap();
    let exchange = {
        let pool = world.pool.clone();
        tokio::spawn(async move {
            exchange_authorization_code(
                &pool,
                &CodeExchange {
                    code_id: code,
                    client_id: client,
                    max_lifetime_seconds: Some(3600),
                    refresh_ttl_seconds: 600,
                },
            )
            .await
            .unwrap()
        })
    };
    // The exchange waits on the user row instead of racing past it.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!exchange.is_finished());
    disabling.commit().await.unwrap();
    assert_eq!(exchange.await.unwrap(), CodeExchangeOutcome::UserInactive);
    assert_eq!(world.live_grants().await, 0);
}

#[tokio::test]
async fn concurrent_client_patches_merge_instead_of_clobbering() {
    let Some(world) = World::new().await else {
        return;
    };
    let (client, _) = world
        .confidential_client(&["sessions:read", "sessions:write"])
        .await;
    let rename = ConfidentialClientPatch {
        name: Some("renamed concurrently".to_owned()),
        ..ConfidentialClientPatch::default()
    };
    let narrow = ConfidentialClientPatch {
        scopes: Some(vec!["sessions:read".to_owned()]),
        ..ConfidentialClientPatch::default()
    };
    let (renamed, narrowed) = tokio::join!(
        update_confidential_client(&world.pool, client, &rename, world.user),
        update_confidential_client(&world.pool, client, &narrow, world.user),
    );
    renamed.unwrap();
    narrowed.unwrap();
    let stored = find_mcp_client_by_id(&world.pool, client)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.name, "renamed concurrently");
    assert_eq!(stored.scopes, ["sessions:read"]);
    assert_eq!(stored.redirect_uris, [CALLBACK]);

    // A dynamically registered client is never edited.
    let dynamic = create_mcp_client(
        &world.pool,
        &NewMcpClient {
            name: format!("tools-{}", unique()),
            redirect_uris: vec!["http://127.0.0.1:3000/cb".to_owned()],
            grant_types: vec!["authorization_code".to_owned()],
            response_types: vec!["code".to_owned()],
            scopes: vec!["mcp:tools".to_owned()],
            metadata: json!({}),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        update_confidential_client(&world.pool, dynamic.id, &rename, world.user)
            .await
            .unwrap(),
        ClientUpdate::NotAdminRegistered
    );
}
