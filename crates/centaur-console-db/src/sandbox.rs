use sqlx::{PgConnection, PgPool};

use crate::{Result, decode_oid};

/// The proxy fields sandbox entitlement JWTs are checked against.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct ConsoleProxy {
    pub id: i64,
    pub name: String,
    pub principal_id: Option<i64>,
}

impl ConsoleProxy {
    /// Console only treats a proxy as authoritative while it carries a
    /// principal; an unassigned proxy can boot and wait for assignment.
    pub fn assigned(&self) -> bool {
        self.principal_id.is_some()
    }
}

/// The proxy named by `oid`, when it exists.
pub async fn find_console_proxy(pool: &PgPool, oid: &str) -> Result<Option<ConsoleProxy>> {
    let Some(id) = decode_oid("prx", oid) else {
        return Ok(None);
    };
    Ok(
        sqlx::query_as("SELECT id, name, principal_id FROM proxies WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?,
    )
}

/// A principal's peer-spawn setting, as admission must see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct PeerSpawnPolicy {
    pub requester_principal_id: Option<i64>,
    pub sandbox_peer_spawns_enabled: bool,
    pub sandbox_peer_spawns_max_active: i32,
    pub sandbox_peer_spawns_max_per_parent: i32,
}

/// Reads the principal's peer-spawn policy through the proxy the sandbox token
/// names, share-locking both rows until `conn`'s transaction ends. `None` when
/// the proxy no longer carries this principal.
///
/// A spawn holds this across its admission, so an operator disabling spawning
/// or lowering a limit, or a proxy being reassigned, waits for spawns already
/// being admitted, and every later spawn reads the new values: any update to
/// either row conflicts with the share lock.
pub async fn lock_peer_spawn_policy(
    conn: &mut PgConnection,
    proxy_oid: &str,
    principal_id: i64,
) -> Result<Option<PeerSpawnPolicy>> {
    let Some(proxy_id) = decode_oid("prx", proxy_oid) else {
        return Ok(None);
    };
    Ok(sqlx::query_as(
        "SELECT x.requester_principal_id, p.sandbox_peer_spawns_enabled, p.sandbox_peer_spawns_max_active, \
                p.sandbox_peer_spawns_max_per_parent \
         FROM proxies x JOIN principals p ON p.id = x.principal_id \
         WHERE x.id = $1 AND p.id = $2 \
         FOR SHARE OF x, p",
    )
    .bind(proxy_id)
    .bind(principal_id)
    .fetch_optional(conn)
    .await?)
}

/// Whether `team_id` belongs to a workspace the Slack bot itself is in. Used
/// to keep the console API's sandbox-delegated authority inside the bot's home
/// workspace.
pub async fn slack_bot_home_team(pool: &PgPool, team_id: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM slack_bot_channels WHERE team_id = $1)")
            .bind(team_id)
            .fetch_one(pool)
            .await?,
    )
}
