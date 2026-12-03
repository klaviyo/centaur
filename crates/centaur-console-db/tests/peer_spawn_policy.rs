//! The peer-spawn policy lock a spawn holds across its admission.
//!
//! Set `CONSOLE_DB_TEST_DATABASE_URL` to a database migrated with
//! `cargo run -p centaur-console-db --example migrate -- <url>`.

use centaur_console_db::{PeerSpawnPolicy, lock_peer_spawn_policy, oid};
use sqlx::PgPool;

mod common;

use common::database;

struct Fixture {
    pool: PgPool,
    principal: i64,
    other_principal: i64,
    proxy: String,
    proxy_id: i64,
}

async fn insert_principal(pool: &PgPool, admin: i64, unique: &str, label: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO principals (foreign_id, name, kind, labels, sandbox_peer_spawns_enabled, \
             created_by_id, created_at, updated_at) \
         VALUES ($1, 'Example', 'slack_dm', '{}', true, $2, now(), now()) RETURNING id",
    )
    .bind(format!("peer-policy-{label}-{unique}"))
    .bind(admin)
    .fetch_one(pool)
    .await
    .unwrap()
}

impl Fixture {
    async fn new() -> Option<Self> {
        let pool = database().await?;
        let unique = format!("{:032x}", rand::random::<u128>());
        let admin: i64 = sqlx::query_scalar(
            "INSERT INTO users (email, admin, status, created_at, updated_at) \
             VALUES ($1, true, 'active', now(), now()) RETURNING id",
        )
        .bind(format!("peer-policy-{unique}@example.com"))
        .fetch_one(&pool)
        .await
        .unwrap();
        let principal = insert_principal(&pool, admin, &unique, "owner").await;
        let other_principal = insert_principal(&pool, admin, &unique, "other").await;
        let proxy_id: i64 = sqlx::query_scalar(
            "INSERT INTO proxies \
                (name, bearer_token_hash, principal_id, principal_assigned_at, created_at, updated_at) \
             VALUES ($1, $1, $2, now(), now(), now()) RETURNING id",
        )
        .bind(format!("peer-policy-{unique}"))
        .bind(principal)
        .fetch_one(&pool)
        .await
        .unwrap();
        Some(Self {
            pool,
            principal,
            other_principal,
            proxy: oid("prx", proxy_id),
            proxy_id,
        })
    }

    /// An operator write that gives up after a short wait, so a held lock
    /// shows up as a timeout instead of a hang.
    async fn try_write(&self, statement: &str, id: i64) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *tx)
            .await?;
        sqlx::query(statement).bind(id).execute(&mut *tx).await?;
        tx.commit().await
    }
}

const DISABLE: &str = "UPDATE principals SET sandbox_peer_spawns_enabled = false WHERE id = $1";

#[tokio::test]
async fn a_disable_waits_for_the_spawn_being_admitted_and_later_spawns_see_it() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let mut spawn = fixture.pool.begin().await.unwrap();
    let policy = lock_peer_spawn_policy(&mut spawn, &fixture.proxy, fixture.principal)
        .await
        .unwrap();
    assert_eq!(
        policy,
        Some(PeerSpawnPolicy {
            requester_principal_id: None,
            sandbox_peer_spawns_enabled: true,
            sandbox_peer_spawns_max_active: 4,
            sandbox_peer_spawns_max_per_parent: 10,
        })
    );
    let blocked = fixture
        .try_write(DISABLE, fixture.principal)
        .await
        .expect_err("the disable waits while a spawn holds the policy");
    assert_eq!(
        blocked
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("55P03"),
        "{blocked}"
    );
    spawn.rollback().await.unwrap();

    fixture.try_write(DISABLE, fixture.principal).await.unwrap();
    let mut later = fixture.pool.begin().await.unwrap();
    let policy = lock_peer_spawn_policy(&mut later, &fixture.proxy, fixture.principal)
        .await
        .unwrap()
        .expect("still assigned");
    assert!(!policy.sandbox_peer_spawns_enabled);
}

#[tokio::test]
async fn a_reassigned_proxy_waits_and_then_reads_as_unassigned() {
    let Some(fixture) = Fixture::new().await else {
        return;
    };
    let reassign = format!(
        "UPDATE proxies SET principal_id = {} WHERE id = $1",
        fixture.other_principal
    );
    let mut spawn = fixture.pool.begin().await.unwrap();
    assert!(
        lock_peer_spawn_policy(&mut spawn, &fixture.proxy, fixture.principal)
            .await
            .unwrap()
            .is_some()
    );
    fixture
        .try_write(&reassign, fixture.proxy_id)
        .await
        .expect_err("the reassignment waits while a spawn holds the binding");
    spawn.rollback().await.unwrap();

    fixture
        .try_write(&reassign, fixture.proxy_id)
        .await
        .unwrap();
    let mut later = fixture.pool.begin().await.unwrap();
    assert_eq!(
        lock_peer_spawn_policy(&mut later, &fixture.proxy, fixture.principal)
            .await
            .unwrap(),
        None
    );
}
