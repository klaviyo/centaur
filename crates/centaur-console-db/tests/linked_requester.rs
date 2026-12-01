//! Klaviyo fork: resolving a Linear turn's requester to the Console user who
//! linked that Linear account, against a Postgres database holding Console's
//! schema.
//!
//! Set `CONSOLE_DB_TEST_DATABASE_URL` to a database migrated with
//! `cargo run -p centaur-console-db --example migrate -- <url>`. Each test
//! inserts uniquely named rows, so tests can share one database.

use centaur_console_db::areas::auth_pages::provision_linked_requester_principal;
use sqlx::PgPool;

mod common;

use common::database;

async fn user(pool: &PgPool, email: &str, status: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO users (email, status, created_at, updated_at) \
         VALUES ($1, $2, now(), now()) RETURNING id",
    )
    .bind(email)
    .bind(status)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A Linear OAuth app; `shared` apps are one org-wide account.
async fn linear_app(pool: &PgPool, slug: &str, by: i64, shared: bool) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO oauth_apps (client_id, created_by_id, provider, slug, shared, \
             created_at, updated_at) \
         VALUES ($1, $2, 'linear', $1, $3, now(), now()) RETURNING id",
    )
    .bind(slug)
    .bind(by)
    .bind(shared)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn link(pool: &PgPool, app: i64, user: i64, subject: &str) {
    sqlx::query(
        "INSERT INTO broker_credentials (oauth_app_id, created_by_id, provider_subject, \
             token_endpoint, created_at, updated_at) \
         VALUES ($1, $2, $3, 'https://api.linear.app/oauth/token', now(), now())",
    )
    .bind(app)
    .bind(user)
    .bind(subject)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn resolves_only_the_one_active_user_who_linked_the_account() {
    let Some(pool) = database().await else {
        return;
    };
    let unique = format!("{:016x}", rand::random::<u64>());
    let ada = user(&pool, &format!("ada-{unique}@example.com"), "active").await;
    let app = linear_app(&pool, &format!("linear-{unique}"), ada, false).await;
    let subject = format!("lin-{unique}");
    link(&pool, app, ada, &subject).await;

    let linked = provision_linked_requester_principal(&pool, "linear", &format!(" {subject} "))
        .await
        .unwrap()
        .expect("the linked user resolves");
    let console_user_id: Option<i64> =
        sqlx::query_scalar("SELECT console_user_id FROM principals WHERE id = $1")
            .bind(linked.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(console_user_id, Some(ada));

    // Unknown accounts, other providers, and blank subjects resolve to no one.
    for (provider, subject) in [
        ("linear", format!("lin-ghost-{unique}")),
        ("github", subject.clone()),
        ("linear", "  ".to_owned()),
    ] {
        assert!(
            provision_linked_requester_principal(&pool, provider, &subject)
                .await
                .unwrap()
                .is_none(),
            "{provider}:{subject:?}"
        );
    }

    // A second active user linking the same account through another app makes
    // it ambiguous. One app holds each account once.
    let grace = user(&pool, &format!("grace-{unique}@example.com"), "active").await;
    let other_app = linear_app(&pool, &format!("linear-other-{unique}"), grace, false).await;
    link(&pool, other_app, grace, &subject).await;
    assert!(
        provision_linked_requester_principal(&pool, "linear", &subject)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn ignores_shared_apps_and_inactive_users() {
    let Some(pool) = database().await else {
        return;
    };
    let unique = format!("{:016x}", rand::random::<u64>());
    let admin = user(&pool, &format!("admin-{unique}@example.com"), "active").await;
    let shared = linear_app(&pool, &format!("linear-shared-{unique}"), admin, true).await;
    let shared_subject = format!("lin-shared-{unique}");
    link(&pool, shared, admin, &shared_subject).await;

    let disabled = user(&pool, &format!("disabled-{unique}@example.com"), "disabled").await;
    let personal = linear_app(&pool, &format!("linear-{unique}"), admin, false).await;
    let disabled_subject = format!("lin-disabled-{unique}");
    link(&pool, personal, disabled, &disabled_subject).await;

    for subject in [shared_subject, disabled_subject] {
        assert!(
            provision_linked_requester_principal(&pool, "linear", &subject)
                .await
                .unwrap()
                .is_none(),
            "{subject}"
        );
    }
}
