//! Admission for `sessions.spawn_peer`: a sandboxed turn starting a peer
//! session under its own principal.
//!
//! A spawn is admitted and started in one transaction holding the principal's
//! peer-spawn advisory lock: the parent's sandbox binding and the limits are
//! checked, then the peer's brief, its first execution and its spawn row are
//! written together. Concurrent spawns for one principal (from any parent, on
//! any replica) are therefore decided one at a time against the same counts,
//! and there is no reserved-but-not-started state that could leak, expire or
//! be released by another attempt. The lock is per principal because the
//! concurrency limit is per principal; the per-parent limit is checked under
//! the same lock, since a parent belongs to exactly one principal.
//!
//! Only `started` rows count. Migration 9002 reconciled rows the earlier
//! two-step admission left behind; a non-`started` row written by an older
//! release after a rollback is ignored here and taken over by the next spawn
//! with the same key.

use centaur_session_core::{SessionMessageInput, ThreadKey};
use serde_json::Value;
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::{PgSessionStore, SessionStoreError};

/// The idempotency key of a peer's admitted execution.
pub const PEER_EXECUTION_IDEMPOTENCY_KEY: &str = "peer-spawn";

/// The execution states that keep a peer in its concurrency slot.
const ACTIVE_EXECUTION_STATUSES: [&str; 2] = ["queued", "running"];

/// Marks a request digest written by this release. The first release (#92)
/// wrote unprefixed digests in another format; only those rows are matched
/// against [`PeerSpawnRequest::legacy_request_digest`].
pub const PEER_DIGEST_PREFIX: &str = "v2:";

/// How long an admission may wait on a lock or a statement. The caller holds
/// the Console's policy rows share-locked meanwhile, so the wait is bounded.
const ADMISSION_TIMEOUTS: [&str; 2] = [
    "set local lock_timeout = '5s'",
    "set local statement_timeout = '5s'",
];

/// What one spawn asks for. The caller derives the principal, the parent, its
/// sandbox and the child thread key; none of them come from the request body.
#[derive(Clone, Debug)]
pub struct PeerSpawnRequest<'a> {
    pub principal: &'a str,
    pub parent_thread_key: &'a str,
    /// The sandbox that asked. Admission re-checks, under a lock that a
    /// sandbox detach also takes, that the parent is still bound to it.
    pub parent_sandbox_id: &'a str,
    pub child_thread_key: &'a str,
    pub idempotency_key: &'a str,
    /// A digest of the request as the caller sent it, prefixed with
    /// [`PEER_DIGEST_PREFIX`]. A replay must carry the same digest; a
    /// different one under the same key is refused.
    pub request_digest: &'a str,
    /// The first release's digest of the same request, accepted only for a
    /// row that release wrote.
    pub legacy_request_digest: Option<&'a str>,
}

impl PeerSpawnRequest<'_> {
    /// Whether a stored digest is this request's.
    pub fn digest_matches(&self, stored: &str) -> bool {
        stored == self.request_digest
            || (!stored.starts_with(PEER_DIGEST_PREFIX)
                && self.legacy_request_digest == Some(stored))
    }
}

#[derive(Debug, serde::Serialize)]
pub struct PeerStopResult {
    pub thread_key: String,
    pub execution_id: String,
    pub status: String,
}

/// The peer's brief and first execution, written with the spawn row.
#[derive(Clone, Debug)]
pub struct PeerExecutionSeed<'a> {
    /// Authenticated requester bound to the parent proxy at admission.
    pub requester_principal: Option<&'a str>,
    /// The brief, stored under this message ID. Nothing has run on the peer
    /// before admission, so a brief an earlier refused attempt left is
    /// replaced, and the peer always starts on the admitted request's brief.
    pub brief: &'a SessionMessageInput,
    pub brief_message_id: &'a str,
    /// The peer's `metadata.peer` on its session, written with the brief so
    /// it describes the admitted request rather than whichever request
    /// created the session.
    pub peer_metadata: Value,
    pub metadata: Value,
    /// The persisted execute request the dispatcher (or orphan adoption)
    /// replays.
    pub request: Value,
}

/// The principal's configured limits, read from the Console at request time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerSpawnLimits {
    /// Peers with a queued or running execution, across all of the principal's
    /// parents.
    pub max_active_per_principal: i64,
    /// Peers one parent session may ever create.
    pub max_per_parent: i64,
}

/// Which limit refused a spawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerSpawnLimit {
    ActivePerPrincipal,
    PerParent,
}

impl PeerSpawnLimit {
    /// The stable wire name the overlay CLI reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActivePerPrincipal => "max_active_peers_per_principal",
            Self::PerParent => "max_peers_per_parent",
        }
    }
}

/// One started peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerSpawn {
    pub id: i64,
    pub principal: String,
    pub parent_thread_key: String,
    pub child_thread_key: String,
    pub execution_id: String,
}

/// A started peer and the digest it was admitted with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerSpawnRecord {
    pub spawn: PeerSpawn,
    pub request_digest: String,
}

/// The outcome of [`PgSessionStore::check_peer_spawn`] and
/// [`PgSessionStore::admit_and_start_peer_spawn`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerSpawnAdmission {
    /// `check_peer_spawn` only: the spawn fits the limits right now.
    Allowed,
    /// `admit_and_start_peer_spawn` only: the spawn row, the brief and the
    /// execution are written.
    Started(PeerSpawn),
    /// The same request was already started. No slot is consumed.
    Replayed(PeerSpawn),
    /// The parent is itself a peer; peers cannot spawn peers.
    PeerOfPeer,
    /// The parent session is no longer bound to the sandbox that asked.
    ParentUnbound,
    /// The idempotency key was already used for a different request.
    KeyConflict,
    Denied {
        limit: PeerSpawnLimit,
        max: i64,
        current: i64,
    },
}

#[derive(FromRow)]
struct PeerSpawnRow {
    id: i64,
    principal: String,
    parent_thread_key: String,
    child_thread_key: String,
    request_digest: String,
    execution_id: Option<String>,
}

impl PeerSpawnRow {
    /// `None` for a started row with no execution, which only damaged data
    /// can hold (migration 9002 keeps such rows rather than drop them).
    fn into_record(self) -> Option<PeerSpawnRecord> {
        Some(PeerSpawnRecord {
            request_digest: self.request_digest,
            spawn: PeerSpawn {
                id: self.id,
                principal: self.principal,
                parent_thread_key: self.parent_thread_key,
                child_thread_key: self.child_thread_key,
                execution_id: self.execution_id?,
            },
        })
    }
}

const SPAWN_COLUMNS: &str =
    "id, principal, parent_thread_key, child_thread_key, request_digest, execution_id";

impl PgSessionStore {
    /// The spawn already started under this parent and idempotency key.
    pub async fn find_peer_spawn(
        &self,
        parent_thread_key: &str,
        idempotency_key: &str,
    ) -> Result<Option<PeerSpawnRecord>, SessionStoreError> {
        Ok(sqlx::query_as::<_, PeerSpawnRow>(&format!(
            "select {SPAWN_COLUMNS} from session_peer_spawns \
             where parent_thread_key = $1 and idempotency_key = $2 \
               and state = 'started' and execution_id is not null"
        ))
        .bind(parent_thread_key)
        .bind(idempotency_key)
        .fetch_optional(&self.pool)
        .await?
        .and_then(PeerSpawnRow::into_record))
    }

    /// Decides the spawn without writing anything, so a refused spawn creates
    /// no peer session. The decision is repeated, atomically, by
    /// [`Self::admit_and_start_peer_spawn`].
    pub async fn check_peer_spawn(
        &self,
        request: &PeerSpawnRequest<'_>,
        limits: PeerSpawnLimits,
    ) -> Result<PeerSpawnAdmission, SessionStoreError> {
        let mut tx = self.begin_admission().await?;
        let decision = decide(&mut tx, request, limits).await?;
        tx.rollback().await?;
        Ok(decision)
    }

    /// Admits the spawn and, when it fits, writes the peer's brief, its
    /// metadata, its first execution and its spawn row in the same
    /// transaction. The peer session must already exist.
    pub async fn admit_and_start_peer_spawn(
        &self,
        request: &PeerSpawnRequest<'_>,
        limits: PeerSpawnLimits,
        seed: PeerExecutionSeed<'_>,
    ) -> Result<PeerSpawnAdmission, SessionStoreError> {
        let mut tx = self.begin_admission().await?;
        let decision = decide(&mut tx, request, limits).await?;
        if decision != PeerSpawnAdmission::Allowed {
            return Ok(decision);
        }

        // No execution exists, so whatever brief is stored was never run.
        sqlx::query(
            "delete from session_messages where thread_key = $1 and client_message_id = $2",
        )
        .bind(request.child_thread_key)
        .bind(seed.brief.client_message_id.as_deref())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "insert into session_messages \
                 (message_id, thread_key, client_message_id, role, parts, metadata) \
             values ($1, $2, $3, $4, $5, $6)",
        )
        .bind(seed.brief_message_id)
        .bind(request.child_thread_key)
        .bind(seed.brief.client_message_id.as_deref())
        .bind(seed.brief.role.as_ref())
        .bind(Value::Array(seed.brief.parts.clone()))
        .bind(&seed.brief.metadata)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "update sessions set metadata = jsonb_set(metadata, '{peer}', $2, true), \
                 updated_at = now() \
             where thread_key = $1",
        )
        .bind(request.child_thread_key)
        .bind(&seed.peer_metadata)
        .execute(&mut *tx)
        .await?;
        // `decide` saw no execution for this key. One appearing now, or the
        // row turning started, is an older release writing the same key
        // concurrently (only while versions are mixed): the key is taken.
        let inserted = sqlx::query_scalar::<_, String>(
            r#"
            insert into session_executions
                (execution_id, thread_key, idempotency_key, status, metadata, request)
            values ($1, $2, $3, 'queued', $4, $5)
            returning execution_id
            "#,
        )
        .bind(format!("exe_{}", Uuid::new_v4().simple()))
        .bind(request.child_thread_key)
        .bind(PEER_EXECUTION_IDEMPOTENCY_KEY)
        .bind(seed.metadata)
        .bind(seed.request)
        .fetch_one(&mut *tx)
        .await;
        let execution_id = match inserted {
            Ok(execution_id) => execution_id,
            // Either unique index (the key, or one active execution per
            // thread) means the deterministic child is already taken.
            Err(error) if is_unique_violation(&error) => {
                return Ok(PeerSpawnAdmission::KeyConflict);
            }
            Err(error) => return Err(error.into()),
        };
        let Some(row) =
            record_started(&mut tx, request, &execution_id, seed.requester_principal).await?
        else {
            return Ok(PeerSpawnAdmission::KeyConflict);
        };
        tx.commit().await?;
        Ok(PeerSpawnAdmission::Started(started_spawn(row)))
    }

    /// Whether `execution_id` is the admitted execution of a started peer on
    /// this thread. Orphan adoption runs a peer's queued execution only then.
    pub async fn is_admitted_peer_execution(
        &self,
        child_thread_key: &str,
        execution_id: &str,
    ) -> Result<bool, SessionStoreError> {
        Ok(sqlx::query_scalar(
            "select exists (select 1 from session_peer_spawns \
             where child_thread_key = $1 and coalesce(resumed_execution_id, execution_id) = $2 and state = 'started')",
        )
        .bind(child_thread_key)
        .bind(execution_id)
        .fetch_one(&self.pool)
        .await?)
    }

    /// The requester of this exact admitted execution, including after recovery.
    /// Legacy and requester-less admissions carry no delegated authority.
    pub async fn peer_execution_requester(
        &self,
        child_thread_key: &str,
        execution_id: &str,
    ) -> Result<Option<String>, SessionStoreError> {
        Ok(sqlx::query_scalar(
            "select requester_principal from session_peer_spawns \
             where child_thread_key = $1 and coalesce(resumed_execution_id, execution_id) = $2 and state = 'started'",
        )
        .bind(child_thread_key)
        .bind(execution_id)
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    /// Stop one admitted execution, or all active children of this bound parent.
    /// Lock executions against the queued-to-running transition. A running
    /// turn keeps its quota slot until the harness reports a terminal result.
    pub async fn request_peer_stops(
        &self,
        parent: &ThreadKey,
        sandbox: &str,
        principal: &str,
        execution_id: Option<&str>,
    ) -> Result<Vec<PeerStopResult>, SessionStoreError> {
        let mut tx = self.begin_admission().await?;
        // Serialize cancellation with wake admission, including a wait whose
        // registering execution has already finished.
        sqlx::query(
            "select pg_advisory_xact_lock(hashtextextended('centaur:peer-spawn:' || $1::text, 0))",
        )
        .bind(principal)
        .execute(&mut *tx)
        .await?;
        let bound: Option<String> = sqlx::query_scalar(
            "select thread_key from sessions where thread_key = $1 and sandbox_id = $2 for share",
        )
        .bind(parent.as_str())
        .bind(sandbox)
        .fetch_optional(&mut *tx)
        .await?;
        if bound.is_none() {
            return Err(SessionStoreError::NotFound {
                thread_key: parent.to_string(),
            });
        }
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "select e.thread_key, e.execution_id, e.status
             from session_peer_spawns p join session_executions e
               on e.execution_id = coalesce(p.resumed_execution_id,p.execution_id) and e.thread_key = p.child_thread_key
             where p.parent_thread_key = $1 and p.principal = $2 and p.state = 'started'
               and (($3::text is null and (e.status in ('queued','running') or exists (select 1 from swarm_board_waits w where w.execution_id=e.execution_id))) or $3 in (e.execution_id,p.execution_id))
             order by e.execution_id for update of e",
        )
        .bind(parent.as_str())
        .bind(principal)
        .bind(execution_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut results = Vec::with_capacity(rows.len());
        for (thread_key, execution_id, mut status) in rows {
            let parked = sqlx::query("delete from swarm_board_waits where execution_id=$1")
                .bind(&execution_id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                > 0;
            if parked && status == "completed" {
                status = "cancelled".into();
            }
            if status == "queued" {
                sqlx::query("update session_executions set status = 'cancelled', completed_at = now(), updated_at = now(), error = 'Stopped by parent' where execution_id = $1")
                    .bind(&execution_id).execute(&mut *tx).await?;
                let key = ThreadKey::parse(&thread_key)
                    .map_err(|e| SessionStoreError::InvalidPersistedValue(e.to_string()))?;
                crate::insert_session_event(
                    &mut *tx,
                    &key,
                    Some(&execution_id),
                    "session.execution_cancelled",
                    serde_json::json!({"execution_id":execution_id, "reason":"Stopped by parent"}),
                )
                .await?;
                status = "cancelled".to_owned();
            } else if status == "running" {
                sqlx::query("update session_peer_spawns set stop_requested = true where child_thread_key = $1 and not stop_requested")
                    .bind(&thread_key).execute(&mut *tx).await?;
                status = "stop_requested".to_owned();
            }
            results.push(PeerStopResult {
                thread_key,
                execution_id,
                status,
            });
        }
        tx.commit().await?;
        Ok(results)
    }

    /// Read by the replica holding the execution's stdout lease.
    pub async fn stopping_peer_sandbox(
        &self,
        thread_key: &ThreadKey,
        execution_id: &str,
    ) -> Result<Option<String>, SessionStoreError> {
        Ok(sqlx::query_scalar("select s.sandbox_id from session_peer_spawns p join sessions s on s.thread_key = p.child_thread_key where p.child_thread_key = $1 and coalesce(p.resumed_execution_id,p.execution_id) = $2 and p.stop_requested and s.sandbox_id is not null")
            .bind(thread_key.as_str()).bind(execution_id).fetch_optional(&self.pool).await?)
    }

    async fn begin_admission(&self) -> Result<Transaction<'static, Postgres>, SessionStoreError> {
        let mut tx = self.pool.begin().await?;
        for timeout in ADMISSION_TIMEOUTS {
            sqlx::query(timeout).execute(&mut *tx).await?;
        }
        Ok(tx)
    }

    /// Whether the session was started as someone's peer.
    pub async fn is_peer_session(&self, thread_key: &str) -> Result<bool, SessionStoreError> {
        Ok(sqlx::query_scalar(
            "select exists (select 1 from session_peer_spawns where child_thread_key = $1 and state = 'started')",
        )
        .bind(thread_key)
        .fetch_one(&self.pool)
        .await?)
    }

    /// The sessions currently bound to a sandbox, at most two: a sandbox serves
    /// one session, so a second row means the binding is ambiguous.
    pub async fn sessions_for_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<Vec<String>, SessionStoreError> {
        Ok(sqlx::query_scalar(
            "select thread_key from sessions where sandbox_id = $1 order by thread_key limit 2",
        )
        .bind(sandbox_id)
        .fetch_all(&self.pool)
        .await?)
    }
}

/// Writes the started row for this key, taking over a row an older release
/// left unstarted. `None` when that row turned started meanwhile.
async fn record_started(
    tx: &mut Transaction<'_, Postgres>,
    request: &PeerSpawnRequest<'_>,
    execution_id: &str,
    requester_principal: Option<&str>,
) -> Result<Option<PeerSpawnRow>, SessionStoreError> {
    Ok(sqlx::query_as::<_, PeerSpawnRow>(&format!(
        "insert into session_peer_spawns \
             (principal, parent_thread_key, child_thread_key, idempotency_key, \
              request_digest, state, execution_id, requester_principal) \
         values ($1, $2, $3, $4, $5, 'started', $6, $7) \
         on conflict (parent_thread_key, idempotency_key) do update set \
             principal = excluded.principal, child_thread_key = excluded.child_thread_key, \
             request_digest = excluded.request_digest, state = 'started', \
             requester_principal = excluded.requester_principal, \
             execution_id = excluded.execution_id, error = null, updated_at = now() \
         where session_peer_spawns.state <> 'started' \
         returning {SPAWN_COLUMNS}"
    ))
    .bind(request.principal)
    .bind(request.parent_thread_key)
    .bind(request.child_thread_key)
    .bind(request.idempotency_key)
    .bind(request.request_digest)
    .bind(execution_id)
    .bind(requester_principal)
    .fetch_optional(&mut **tx)
    .await?)
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .is_some_and(|code| code == "23505")
}

fn started_spawn(row: PeerSpawnRow) -> PeerSpawn {
    row.into_record()
        .expect("the spawn row was just written with its execution")
        .spawn
}

/// The admission decision, taken under the principal's peer-spawn lock.
async fn decide(
    tx: &mut Transaction<'_, Postgres>,
    request: &PeerSpawnRequest<'_>,
    limits: PeerSpawnLimits,
) -> Result<PeerSpawnAdmission, SessionStoreError> {
    sqlx::query(
        "select pg_advisory_xact_lock(hashtextextended('centaur:peer-spawn:' || $1::text, 0))",
    )
    .bind(request.principal)
    .execute(&mut **tx)
    .await?;

    let parent_is_peer: bool = sqlx::query_scalar(
        "select exists (select 1 from session_peer_spawns where child_thread_key = $1 and state = 'started')",
    )
    .bind(request.parent_thread_key)
    .fetch_one(&mut **tx)
    .await?;
    if parent_is_peer {
        return Ok(PeerSpawnAdmission::PeerOfPeer);
    }

    // The parent must still be bound to the sandbox that asked, before
    // anything else is answered: a replay, too, goes only to the sandbox the
    // parent is bound to now. A sandbox detach locks this row for update, so
    // it either finished before this read (and the request is refused) or
    // waits until admission commits.
    let parent_sandbox: Option<Option<String>> =
        sqlx::query_scalar("select sandbox_id from sessions where thread_key = $1 for share")
            .bind(request.parent_thread_key)
            .fetch_optional(&mut **tx)
            .await?;
    if parent_sandbox.flatten().as_deref() != Some(request.parent_sandbox_id) {
        return Ok(PeerSpawnAdmission::ParentUnbound);
    }

    if let Some(existing) = sqlx::query_as::<_, PeerSpawnRow>(&format!(
        "select {SPAWN_COLUMNS} from session_peer_spawns \
         where parent_thread_key = $1 and idempotency_key = $2 and state = 'started'"
    ))
    .bind(request.parent_thread_key)
    .bind(request.idempotency_key)
    .fetch_optional(&mut **tx)
    .await?
    {
        let same = request.digest_matches(&existing.request_digest)
            && existing.principal == request.principal
            && existing.child_thread_key == request.child_thread_key;
        return Ok(match existing.into_record() {
            Some(record) if same => PeerSpawnAdmission::Replayed(record.spawn),
            // A different request, or a started row with no execution: the
            // key is taken either way.
            _ => PeerSpawnAdmission::KeyConflict,
        });
    }

    // An execution for this key with no started row is an older release's
    // start that never recorded itself, or a generic execute on the peer
    // thread. Neither can be told apart from a real start, so the key is
    // refused rather than adopted, and orphan adoption fails the execution if
    // it is still queued.
    let orphaned: bool = sqlx::query_scalar(
        "select exists (select 1 from session_executions \
         where thread_key = $1 and idempotency_key = $2)",
    )
    .bind(request.child_thread_key)
    .bind(PEER_EXECUTION_IDEMPOTENCY_KEY)
    .fetch_one(&mut **tx)
    .await?;
    if orphaned {
        return Ok(PeerSpawnAdmission::KeyConflict);
    }

    let per_parent: i64 = sqlx::query_scalar(
        "select count(*) from session_peer_spawns where parent_thread_key = $1 and state = 'started'",
    )
    .bind(request.parent_thread_key)
    .fetch_one(&mut **tx)
    .await?;
    if per_parent >= limits.max_per_parent {
        return Ok(PeerSpawnAdmission::Denied {
            limit: PeerSpawnLimit::PerParent,
            max: limits.max_per_parent,
            current: per_parent,
        });
    }

    let active: i64 = sqlx::query_scalar(
        r#"
        select count(*)
        from session_peer_spawns spawn
        where spawn.principal = $1
          and spawn.state = 'started'
          and exists (select 1 from session_executions execution
                      where execution.thread_key = spawn.child_thread_key
                        and execution.status = any($2))
        "#,
    )
    .bind(request.principal)
    .bind(&ACTIVE_EXECUTION_STATUSES[..])
    .fetch_one(&mut **tx)
    .await?;
    if active >= limits.max_active_per_principal {
        return Ok(PeerSpawnAdmission::Denied {
            limit: PeerSpawnLimit::ActivePerPrincipal,
            max: limits.max_active_per_principal,
            current: active,
        });
    }
    Ok(PeerSpawnAdmission::Allowed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use centaur_session_core::{HarnessType, MessageRole, ThreadKey};
    use futures_util::future::join_all;
    use serde_json::json;

    use super::*;

    async fn test_store() -> Option<PgSessionStore> {
        // CI sets the store's own variable for this crate; the runtime's is
        // accepted too, so one local database serves both suites.
        let Some(url) = [
            "SESSION_SQLX_TEST_DATABASE_URL",
            "SESSION_RUNTIME_TEST_DATABASE_URL",
        ]
        .into_iter()
        .find_map(|name| std::env::var(name).ok()) else {
            eprintln!("skipping: SESSION_SQLX_TEST_DATABASE_URL not set");
            return None;
        };
        // Concurrent migration runs on a fresh database deadlock on the
        // migrator's lock, so the tests in this process migrate once.
        static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        let store = PgSessionStore::connect(&url)
            .await
            .expect("connect test db");
        MIGRATED
            .get_or_init(|| async {
                store
                    .run_migrations(crate::TextSearchBackend::Postgres)
                    .await
                    .expect("run migrations");
            })
            .await;
        Some(store)
    }

    fn unique(prefix: &str) -> String {
        format!("{prefix}{}", Uuid::new_v4().simple())
    }

    fn limits(max_active: i64, max_per_parent: i64) -> PeerSpawnLimits {
        PeerSpawnLimits {
            max_active_per_principal: max_active,
            max_per_parent,
        }
    }

    async fn ensure_session(store: &PgSessionStore, thread_key: &str) {
        store
            .create_or_get_session(
                &ThreadKey::parse(thread_key.to_owned()).unwrap(),
                &HarnessType::ClaudeCode,
                None,
                json!({}),
                BTreeMap::new(),
            )
            .await
            .expect("create session");
    }

    fn sandbox_of(parent: &str) -> String {
        format!("sbx-{parent}")
    }

    async fn bind_sandbox(store: &PgSessionStore, thread_key: &str, sandbox_id: Option<&str>) {
        sqlx::query("update sessions set sandbox_id = $2 where thread_key = $1")
            .bind(thread_key)
            .bind(sandbox_id)
            .execute(store.pool())
            .await
            .unwrap();
    }

    struct Spawn {
        principal: String,
        parent: String,
        sandbox: String,
        key: String,
        child: String,
        digest: String,
    }

    impl Spawn {
        /// A spawn whose parent is bound to its sandbox and whose peer session
        /// already exists, as the runtime creates it before admission.
        async fn new(store: &PgSessionStore, principal: &str, parent: &str, key: &str) -> Self {
            ensure_session(store, parent).await;
            let sandbox = sandbox_of(parent);
            bind_sandbox(store, parent, Some(&sandbox)).await;
            let child = unique("peer:");
            ensure_session(store, &child).await;
            Self {
                principal: principal.to_owned(),
                parent: parent.to_owned(),
                sandbox,
                key: key.to_owned(),
                child,
                digest: "digest".to_owned(),
            }
        }

        fn request(&self) -> PeerSpawnRequest<'_> {
            PeerSpawnRequest {
                principal: &self.principal,
                parent_thread_key: &self.parent,
                parent_sandbox_id: &self.sandbox,
                child_thread_key: &self.child,
                idempotency_key: &self.key,
                request_digest: &self.digest,
                legacy_request_digest: None,
            }
        }
    }

    fn brief(text: &str) -> SessionMessageInput {
        SessionMessageInput {
            client_message_id: Some("peer-brief".to_owned()),
            role: MessageRole::User,
            parts: vec![json!({ "type": "text", "text": text })],
            metadata: json!({}),
        }
    }

    async fn start_with_brief(
        store: &PgSessionStore,
        spawn: &Spawn,
        limits: PeerSpawnLimits,
        text: &str,
    ) -> PeerSpawnAdmission {
        let brief = brief(text);
        let message_id = unique("msg_");
        store
            .admit_and_start_peer_spawn(
                &spawn.request(),
                limits,
                PeerExecutionSeed {
                    requester_principal: None,
                    brief: &brief,
                    brief_message_id: &message_id,
                    peer_metadata: json!({ "name": text }),
                    metadata: json!({}),
                    request: json!({}),
                },
            )
            .await
            .expect("admit")
    }

    async fn start(
        store: &PgSessionStore,
        spawn: &Spawn,
        limits: PeerSpawnLimits,
    ) -> PeerSpawnAdmission {
        start_with_brief(store, spawn, limits, "go").await
    }

    async fn briefs(store: &PgSessionStore, thread_key: &str) -> Vec<Value> {
        sqlx::query_scalar(
            "select parts from session_messages where thread_key = $1 order by created_at",
        )
        .bind(thread_key)
        .fetch_all(store.pool())
        .await
        .unwrap()
    }

    fn started(admission: PeerSpawnAdmission) -> PeerSpawn {
        match admission {
            PeerSpawnAdmission::Started(spawn) => spawn,
            other => panic!("expected Started, got {other:?}"),
        }
    }

    async fn set_status(store: &PgSessionStore, execution_id: &str, status: &str) {
        sqlx::query("update session_executions set status = $2 where execution_id = $1")
            .bind(execution_id)
            .bind(status)
            .execute(store.pool())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn peer_stop_is_parent_scoped_and_idempotent() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let a = Spawn::new(&store, &principal, &unique("slack:parent"), "a").await;
        let b = Spawn::new(&store, &principal, &unique("slack:other"), "b").await;
        let parent = ThreadKey::parse(a.parent.clone()).unwrap();
        let first = started(start(&store, &a, limits(4, 4)).await);
        let other = started(start(&store, &b, limits(4, 4)).await);
        assert!(
            store
                .request_peer_stops(&parent, &a.sandbox, &principal, Some(&other.execution_id))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .request_peer_stops(&parent, &b.sandbox, &principal, None)
                .await
                .is_err()
        );
        assert!(
            store
                .request_peer_stops(&parent, &a.sandbox, "other-principal", None)
                .await
                .unwrap()
                .is_empty()
        );
        let stopped = store
            .request_peer_stops(&parent, &a.sandbox, &principal, None)
            .await
            .unwrap();
        assert_eq!(stopped.len(), 1);
        assert_eq!(stopped[0].execution_id, first.execution_id);
        assert_eq!(stopped[0].status, "cancelled");
        assert!(
            !store
                .mark_execution_running(&first.execution_id)
                .await
                .unwrap()
                .claimed
        );
        let replay = store
            .request_peer_stops(&parent, &a.sandbox, &principal, Some(&first.execution_id))
            .await
            .unwrap();
        assert_eq!(replay[0].status, "cancelled");
        assert!(
            store
                .mark_execution_running(&other.execution_id)
                .await
                .unwrap()
                .claimed
        );
    }

    #[tokio::test]
    async fn concurrent_spawns_admit_exactly_the_active_limit() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let mut spawns = Vec::new();
        for index in 0..12 {
            spawns.push(
                Spawn::new(
                    &store,
                    &principal,
                    &unique(&format!("slack:p{index}-")),
                    "k",
                )
                .await,
            );
        }
        let outcomes = join_all(
            spawns
                .iter()
                .map(|spawn| start(&store, spawn, limits(3, 10))),
        )
        .await;
        let admitted = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, PeerSpawnAdmission::Started(_)))
            .count();
        let denied = outcomes
            .iter()
            .filter(|outcome| {
                matches!(
                    outcome,
                    PeerSpawnAdmission::Denied {
                        limit: PeerSpawnLimit::ActivePerPrincipal,
                        max: 3,
                        current: 3,
                    }
                )
            })
            .count();
        assert_eq!((admitted, denied), (3, 9), "{outcomes:?}");
    }

    #[tokio::test]
    async fn concurrent_spawns_from_one_parent_admit_exactly_the_parent_limit() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let mut spawns = Vec::new();
        for index in 0..12 {
            spawns.push(Spawn::new(&store, &principal, &parent, &format!("key-{index}")).await);
        }
        let outcomes = join_all(
            spawns
                .iter()
                .map(|spawn| start(&store, spawn, limits(100, 5))),
        )
        .await;
        let admitted = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, PeerSpawnAdmission::Started(_)))
            .count();
        assert_eq!(admitted, 5, "{outcomes:?}");
        assert!(outcomes.iter().all(|outcome| matches!(
            outcome,
            PeerSpawnAdmission::Started(_)
                | PeerSpawnAdmission::Denied {
                    limit: PeerSpawnLimit::PerParent,
                    max: 5,
                    ..
                }
        )));
    }

    #[tokio::test]
    async fn a_replay_returns_the_same_peer_without_taking_a_slot() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let first = Spawn::new(&store, &principal, &parent, "same").await;
        let peer = started(start(&store, &first, limits(1, 10)).await);
        for _ in 0..3 {
            assert_eq!(
                start(&store, &first, limits(1, 10)).await,
                PeerSpawnAdmission::Replayed(peer.clone())
            );
        }
        let found = store
            .find_peer_spawn(&parent, "same")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.spawn, peer);

        let other = Spawn::new(&store, &principal, &parent, "other").await;
        assert_eq!(
            start(&store, &other, limits(1, 10)).await,
            PeerSpawnAdmission::Denied {
                limit: PeerSpawnLimit::ActivePerPrincipal,
                max: 1,
                current: 1
            }
        );
        let changed = Spawn {
            digest: "different".to_owned(),
            child: first.child.clone(),
            ..Spawn::new(&store, &principal, &parent, "same").await
        };
        assert_eq!(
            start(&store, &changed, limits(1, 10)).await,
            PeerSpawnAdmission::KeyConflict
        );
    }

    #[tokio::test]
    async fn a_finished_failed_or_cancelled_peer_frees_its_slot() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let mut previous = started(
            start(
                &store,
                &Spawn::new(&store, &principal, &parent, "a").await,
                limits(1, 10),
            )
            .await,
        );
        for (index, terminal) in ["completed", "failed", "cancelled"].into_iter().enumerate() {
            let waiting = Spawn::new(&store, &principal, &parent, &format!("next-{index}")).await;
            assert!(matches!(
                start(&store, &waiting, limits(1, 10)).await,
                PeerSpawnAdmission::Denied { .. }
            ));
            set_status(&store, &previous.execution_id, terminal).await;
            previous = started(start(&store, &waiting, limits(1, 10)).await);
        }
    }

    #[tokio::test]
    async fn a_peer_cannot_spawn_peers_and_a_check_writes_nothing() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let first = Spawn::new(&store, &principal, &unique("slack:parent-"), "one").await;
        assert_eq!(
            store
                .check_peer_spawn(&first.request(), limits(4, 10))
                .await
                .unwrap(),
            PeerSpawnAdmission::Allowed
        );
        assert!(
            store
                .find_peer_spawn(&first.parent, "one")
                .await
                .unwrap()
                .is_none()
        );
        let peer = started(start(&store, &first, limits(4, 10)).await);
        assert!(store.is_peer_session(&peer.child_thread_key).await.unwrap());

        let nested = Spawn::new(&store, &principal, &peer.child_thread_key, "two").await;
        assert_eq!(
            store
                .check_peer_spawn(&nested.request(), limits(4, 10))
                .await
                .unwrap(),
            PeerSpawnAdmission::PeerOfPeer
        );
        assert_eq!(
            start(&store, &nested, limits(4, 10)).await,
            PeerSpawnAdmission::PeerOfPeer
        );
    }

    #[tokio::test]
    async fn a_leftover_unstarted_row_holds_nothing_and_is_taken_over() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let spawn = Spawn::new(&store, &principal, &parent, "leftover").await;
        // A reservation an older release left behind (after a rollback).
        sqlx::query(
            "insert into session_peer_spawns \
                 (principal, parent_thread_key, child_thread_key, idempotency_key, request_digest, state) \
             values ($1, $2, $3, $4, $5, 'reserved')",
        )
        .bind(&principal)
        .bind(&parent)
        .bind(&spawn.child)
        .bind("leftover")
        .bind("digest")
        .execute(store.pool())
        .await
        .unwrap();
        // It counts against neither limit, and the same key starts normally.
        assert_eq!(
            store
                .check_peer_spawn(&spawn.request(), limits(1, 1))
                .await
                .unwrap(),
            PeerSpawnAdmission::Allowed
        );
        let peer = started(start(&store, &spawn, limits(1, 1)).await);
        assert_eq!(peer.child_thread_key, spawn.child);
    }

    #[tokio::test]
    async fn migration_9002_keeps_started_rows_and_removes_the_rest() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let ran = Spawn::new(&store, &principal, &parent, "ran").await;
        let empty = Spawn::new(&store, &principal, &parent, "empty").await;
        let ran_execution = store
            .create_execution(
                &ThreadKey::parse(ran.child.clone()).unwrap(),
                Some("peer-spawn"),
                json!({}),
            )
            .await
            .unwrap()
            .execution
            .execution_id;
        for (spawn, state) in [(&ran, "failed"), (&empty, "reserved")] {
            sqlx::query(
                "insert into session_peer_spawns \
                     (principal, parent_thread_key, child_thread_key, idempotency_key, request_digest, state) \
                 values ($1, $2, $3, $4, 'digest', $5)",
            )
            .bind(&principal)
            .bind(&parent)
            .bind(&spawn.child)
            .bind(&spawn.key)
            .bind(state)
            .execute(store.pool())
            .await
            .unwrap();
        }
        // A started row whose execution cannot be found is kept, not dropped.
        let lost = Spawn::new(&store, &principal, &parent, "lost").await;
        sqlx::query(
            "insert into session_peer_spawns \
                 (principal, parent_thread_key, child_thread_key, idempotency_key, request_digest, state) \
             values ($1, $2, $3, $4, 'digest', 'started')",
        )
        .bind(&principal)
        .bind(&parent)
        .bind(&lost.child)
        .bind(&lost.key)
        .execute(store.pool())
        .await
        .unwrap();
        // The migration is data only, so it can run again here alongside the
        // other tests; the migration suite runs it on a fresh install.
        sqlx::raw_sql(include_str!(
            "../migrations/9002_session_peer_spawns_started_only.sql"
        ))
        .execute(store.pool())
        .await
        .unwrap();
        let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "select idempotency_key, state, execution_id from session_peer_spawns where parent_thread_key = $1 order by idempotency_key",
        )
        .bind(&parent)
        .fetch_all(store.pool())
        .await
        .unwrap();
        assert_eq!(rows, vec![("lost".to_owned(), "started".to_owned(), None)]);
        // The reservation whose execution ran is gone, and its key stays
        // refused: the execution is not adopted.
        assert_eq!(
            start(&store, &ran, limits(10, 10)).await,
            PeerSpawnAdmission::KeyConflict
        );
        assert!(
            !store
                .is_admitted_peer_execution(&ran.child, &ran_execution)
                .await
                .unwrap()
        );
        // The kept row still holds its key: the same key is refused, not
        // spawned a second time.
        assert_eq!(
            start(&store, &lost, limits(10, 10)).await,
            PeerSpawnAdmission::KeyConflict
        );
    }

    #[tokio::test]
    async fn a_parent_detached_from_its_sandbox_cannot_spawn() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let started_peer = Spawn::new(&store, &principal, &parent, "earlier").await;
        let peer = started(start(&store, &started_peer, limits(4, 10)).await);
        let spawn = Spawn::new(&store, &principal, &parent, "late").await;
        bind_sandbox(&store, &parent, None).await;
        // Even a replay of a peer it started is refused once detached.
        assert_eq!(
            start(&store, &started_peer, limits(4, 10)).await,
            PeerSpawnAdmission::ParentUnbound
        );
        // The sandbox the parent is bound to now gets the replay.
        bind_sandbox(&store, &parent, Some("sbx-replacement")).await;
        let replacement = Spawn {
            sandbox: "sbx-replacement".to_owned(),
            child: started_peer.child.clone(),
            ..Spawn::new(&store, &principal, &parent, "earlier").await
        };
        bind_sandbox(&store, &parent, Some("sbx-replacement")).await;
        assert_eq!(
            start(&store, &replacement, limits(4, 10)).await,
            PeerSpawnAdmission::Replayed(peer)
        );
        bind_sandbox(&store, &parent, None).await;
        assert_eq!(
            start(&store, &spawn, limits(4, 10)).await,
            PeerSpawnAdmission::ParentUnbound
        );
        bind_sandbox(&store, &parent, Some("sbx-someone-else")).await;
        assert_eq!(
            start(&store, &spawn, limits(4, 10)).await,
            PeerSpawnAdmission::ParentUnbound
        );
        assert!(
            store
                .find_peer_spawn(&parent, "late")
                .await
                .unwrap()
                .is_none()
        );
        assert!(briefs(&store, &spawn.child).await.is_empty());
    }

    #[tokio::test]
    async fn the_admitted_request_writes_the_only_brief() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let spawn = Spawn::new(&store, &principal, &parent, "brief").await;
        // A brief an earlier, refused attempt left behind.
        store
            .append_messages(
                &ThreadKey::parse(spawn.child.clone()).unwrap(),
                &[brief("stale")],
            )
            .await
            .unwrap();
        started(start_with_brief(&store, &spawn, limits(4, 10), "admitted").await);
        // A concurrent request with the same key and another brief loses, and
        // writes nothing.
        let rival = Spawn {
            digest: "rival".to_owned(),
            child: spawn.child.clone(),
            ..Spawn::new(&store, &principal, &parent, "brief").await
        };
        assert_eq!(
            start_with_brief(&store, &rival, limits(4, 10), "rival").await,
            PeerSpawnAdmission::KeyConflict
        );
        assert_eq!(
            briefs(&store, &spawn.child).await,
            vec![json!([{ "type": "text", "text": "admitted" }])]
        );
    }

    async fn reserve(store: &PgSessionStore, spawn: &Spawn, digest: &str) {
        sqlx::query(
            "insert into session_peer_spawns \
                 (principal, parent_thread_key, child_thread_key, idempotency_key, request_digest, state) \
             values ($1, $2, $3, $4, $5, 'reserved')",
        )
        .bind(&spawn.principal)
        .bind(&spawn.parent)
        .bind(&spawn.child)
        .bind(&spawn.key)
        .bind(digest)
        .execute(store.pool())
        .await
        .unwrap();
    }

    #[test]
    fn a_legacy_digest_matches_only_a_row_the_first_release_wrote() {
        let request = PeerSpawnRequest {
            principal: "prn_x",
            parent_thread_key: "slack:p",
            parent_sandbox_id: "sbx",
            child_thread_key: "peer:c",
            idempotency_key: "k",
            request_digest: "v2:new",
            legacy_request_digest: Some("old"),
        };
        assert!(request.digest_matches("v2:new"));
        assert!(request.digest_matches("old"));
        assert!(!request.digest_matches("v2:old"));
        assert!(!request.digest_matches("other"));
        let explicit = PeerSpawnRequest {
            legacy_request_digest: Some("v2:other"),
            ..request
        };
        assert!(!explicit.digest_matches("v2:other"));
    }

    #[tokio::test]
    async fn concurrent_same_key_requests_start_one_peer_with_its_own_brief() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let first = Spawn::new(&store, &principal, &parent, "race").await;
        let rival = Spawn {
            digest: "rival".to_owned(),
            child: first.child.clone(),
            ..Spawn::new(&store, &principal, &parent, "race").await
        };
        let (a, b) = tokio::join!(
            start_with_brief(&store, &first, limits(4, 10), "first"),
            start_with_brief(&store, &rival, limits(4, 10), "rival"),
        );
        let winner = match (&a, &b) {
            (PeerSpawnAdmission::Started(_), PeerSpawnAdmission::KeyConflict) => "first",
            (PeerSpawnAdmission::KeyConflict, PeerSpawnAdmission::Started(_)) => "rival",
            other => panic!("expected one start and one conflict, got {other:?}"),
        };
        assert_eq!(
            briefs(&store, &first.child).await,
            vec![json!([{ "type": "text", "text": winner }])]
        );
        let metadata: Value =
            sqlx::query_scalar("select metadata from sessions where thread_key = $1")
                .bind(&first.child)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(metadata["peer"], json!({ "name": winner }));
    }

    #[tokio::test]
    async fn a_key_with_an_execution_but_no_started_row_is_refused() {
        let Some(store) = test_store().await else {
            return;
        };
        let principal = unique("prn_");
        let parent = unique("slack:parent-");
        let child_key = |spawn: &Spawn| ThreadKey::parse(spawn.child.clone()).unwrap();

        // #92 reserved, appended the brief and enqueued, then missed its
        // mark_started. Nothing shows that execution came from the spawn, so
        // even a matching retry is refused, before any limit, and nothing is
        // rewritten.
        let matching = Spawn::new(&store, &principal, &parent, "matching").await;
        reserve(&store, &matching, &matching.digest).await;
        store
            .append_messages(&child_key(&matching), &[brief("ran")])
            .await
            .unwrap();
        let ran = store
            .create_execution(&child_key(&matching), Some("peer-spawn"), json!({}))
            .await
            .unwrap()
            .execution
            .execution_id;
        assert_eq!(
            store
                .check_peer_spawn(&matching.request(), limits(0, 0))
                .await
                .unwrap(),
            PeerSpawnAdmission::KeyConflict
        );
        assert_eq!(
            start_with_brief(&store, &matching, limits(4, 10), "retry").await,
            PeerSpawnAdmission::KeyConflict
        );
        assert_eq!(
            briefs(&store, &matching.child).await,
            vec![json!([{ "type": "text", "text": "ran" }])]
        );
        assert!(
            store
                .find_peer_spawn(&parent, "matching")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !store
                .is_admitted_peer_execution(&matching.child, &ran)
                .await
                .unwrap()
        );

        // The same holds with no reservation at all (a generic execute on
        // the peer thread).
        let unreserved = Spawn::new(&store, &principal, &parent, "unreserved").await;
        let stray = store
            .create_execution(&child_key(&unreserved), Some("peer-spawn"), json!({}))
            .await
            .unwrap()
            .execution
            .execution_id;
        assert_eq!(
            start(&store, &unreserved, limits(4, 10)).await,
            PeerSpawnAdmission::KeyConflict
        );
        assert!(
            !store
                .is_admitted_peer_execution(&unreserved.child, &stray)
                .await
                .unwrap()
        );

        // An admitted peer's execution is the one adoption may run.
        let admitted = started(
            start(
                &store,
                &Spawn::new(&store, &principal, &parent, "ok").await,
                limits(4, 10),
            )
            .await,
        );
        assert!(
            store
                .is_admitted_peer_execution(&admitted.child_thread_key, &admitted.execution_id)
                .await
                .unwrap()
        );
    }
}
