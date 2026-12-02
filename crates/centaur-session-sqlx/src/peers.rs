//! Admission for `sessions.spawn_peer`: a sandboxed turn starting a peer
//! session under its own principal.
//!
//! Admission is one transaction holding the principal's peer-spawn advisory
//! lock, so concurrent spawns for one principal (from any parent, on any
//! replica) are decided one at a time against the same counts. The lock is
//! per principal because the concurrency limit is per principal; the per-parent
//! limit is checked under the same lock, since a parent belongs to exactly one
//! principal.

use sqlx::{FromRow, Postgres, Transaction};

use crate::{PgSessionStore, SessionStoreError};

/// A reservation that has not become `started` within this long is treated as
/// abandoned (api-rs stopped while creating the peer): it no longer holds a
/// concurrency slot, and a retry with the same idempotency key takes it over.
pub const PEER_SPAWN_RESERVATION_TTL_SECONDS: i64 = 600;

/// The execution states that keep a peer in its concurrency slot.
const ACTIVE_EXECUTION_STATUSES: [&str; 2] = ["queued", "running"];

/// What one spawn asks for. The caller derives the principal, the parent and
/// the child thread key; none of them come from the request body.
#[derive(Clone, Debug)]
pub struct PeerSpawnRequest<'a> {
    pub principal: &'a str,
    pub parent_thread_key: &'a str,
    pub child_thread_key: &'a str,
    pub idempotency_key: &'a str,
    /// A digest of the request content (name, brief, harness). A replay must
    /// carry the same digest; a different one under the same key is refused.
    pub request_digest: &'a str,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerSpawnState {
    Reserved,
    Started,
    Failed,
}

impl PeerSpawnState {
    fn parse(value: &str) -> Result<Self, SessionStoreError> {
        match value {
            "reserved" => Ok(Self::Reserved),
            "started" => Ok(Self::Started),
            "failed" => Ok(Self::Failed),
            other => Err(SessionStoreError::InvalidPersistedValue(format!(
                "unknown peer spawn state {other}"
            ))),
        }
    }
}

/// One admitted spawn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerSpawn {
    pub id: i64,
    pub principal: String,
    pub parent_thread_key: String,
    pub child_thread_key: String,
    pub state: PeerSpawnState,
    pub execution_id: Option<String>,
}

/// The outcome of [`PgSessionStore::admit_peer_spawn`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerSpawnAdmission {
    /// A new reservation (or a retry taking over a failed or abandoned one).
    /// It holds a slot until it becomes `started` or `failed`.
    Admitted(PeerSpawn),
    /// The same request was already admitted. No slot is consumed. The peer may
    /// still be starting (`Reserved`), in which case the caller finishes the
    /// idempotent start the same way the first request does.
    Replayed(PeerSpawn),
    /// The parent is itself a peer; peers cannot spawn peers.
    PeerOfPeer,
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
    state: String,
    execution_id: Option<String>,
    stale: bool,
}

impl PeerSpawnRow {
    fn into_spawn(self) -> Result<PeerSpawn, SessionStoreError> {
        Ok(PeerSpawn {
            id: self.id,
            principal: self.principal,
            parent_thread_key: self.parent_thread_key,
            child_thread_key: self.child_thread_key,
            state: PeerSpawnState::parse(&self.state)?,
            execution_id: self.execution_id,
        })
    }
}

impl PgSessionStore {
    /// Decides one spawn atomically and, when it is admitted, records the
    /// reservation before returning.
    pub async fn admit_peer_spawn(
        &self,
        request: &PeerSpawnRequest<'_>,
        limits: PeerSpawnLimits,
    ) -> Result<PeerSpawnAdmission, SessionStoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "select pg_advisory_xact_lock(hashtextextended('centaur:peer-spawn:' || $1::text, 0))",
        )
        .bind(request.principal)
        .execute(&mut *tx)
        .await?;

        let parent_is_peer: bool = sqlx::query_scalar(
            "select exists (select 1 from session_peer_spawns where child_thread_key = $1)",
        )
        .bind(request.parent_thread_key)
        .fetch_one(&mut *tx)
        .await?;
        if parent_is_peer {
            return Ok(PeerSpawnAdmission::PeerOfPeer);
        }

        let existing = sqlx::query_as::<_, PeerSpawnRow>(
            r#"
            select id, principal, parent_thread_key, child_thread_key, request_digest, state,
                   execution_id,
                   (state = 'reserved'
                    and updated_at < now() - make_interval(secs => $3)) as stale
            from session_peer_spawns
            where parent_thread_key = $1 and idempotency_key = $2
            for update
            "#,
        )
        .bind(request.parent_thread_key)
        .bind(request.idempotency_key)
        .bind(PEER_SPAWN_RESERVATION_TTL_SECONDS as f64)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(row) = &existing {
            if row.request_digest != request.request_digest
                || row.principal != request.principal
                || row.child_thread_key != request.child_thread_key
            {
                return Ok(PeerSpawnAdmission::KeyConflict);
            }
            let in_flight = row.state == "reserved" && !row.stale;
            if row.state == "started" || in_flight {
                let spawn = existing.expect("checked above").into_spawn()?;
                tx.commit().await?;
                return Ok(PeerSpawnAdmission::Replayed(spawn));
            }
            // A failed or abandoned attempt: the retry must fit the limits
            // again, since its earlier reservation no longer holds a slot.
        }
        let own_id = existing.as_ref().map(|row| row.id);

        let per_parent = count_per_parent(&mut tx, request.parent_thread_key, own_id).await?;
        if per_parent >= limits.max_per_parent {
            return Ok(PeerSpawnAdmission::Denied {
                limit: PeerSpawnLimit::PerParent,
                max: limits.max_per_parent,
                current: per_parent,
            });
        }
        let active = count_active(&mut tx, request.principal, own_id).await?;
        if active >= limits.max_active_per_principal {
            return Ok(PeerSpawnAdmission::Denied {
                limit: PeerSpawnLimit::ActivePerPrincipal,
                max: limits.max_active_per_principal,
                current: active,
            });
        }

        let row = match own_id {
            Some(id) => {
                sqlx::query_as::<_, PeerSpawnRow>(
                    r#"
                    update session_peer_spawns
                    set state = 'reserved', error = null, updated_at = now()
                    where id = $1
                    returning id, principal, parent_thread_key, child_thread_key, request_digest,
                              state, execution_id, false as stale
                    "#,
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?
            }
            None => {
                sqlx::query_as::<_, PeerSpawnRow>(
                    r#"
                    insert into session_peer_spawns
                        (principal, parent_thread_key, child_thread_key, idempotency_key,
                         request_digest, state)
                    values ($1, $2, $3, $4, $5, 'reserved')
                    returning id, principal, parent_thread_key, child_thread_key, request_digest,
                              state, execution_id, false as stale
                    "#,
                )
                .bind(request.principal)
                .bind(request.parent_thread_key)
                .bind(request.child_thread_key)
                .bind(request.idempotency_key)
                .bind(request.request_digest)
                .fetch_one(&mut *tx)
                .await?
            }
        };
        tx.commit().await?;
        Ok(PeerSpawnAdmission::Admitted(row.into_spawn()?))
    }

    /// Records that the peer's first execution is enqueued.
    pub async fn mark_peer_spawn_started(
        &self,
        id: i64,
        execution_id: &str,
    ) -> Result<(), SessionStoreError> {
        sqlx::query(
            r#"
            update session_peer_spawns
            set state = 'started', execution_id = $2, error = null, updated_at = now()
            where id = $1
            "#,
        )
        .bind(id)
        .bind(execution_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Releases a reservation whose peer could not be started. A started spawn
    /// is never failed: its slot follows its executions instead.
    pub async fn mark_peer_spawn_failed(
        &self,
        id: i64,
        error: &str,
    ) -> Result<(), SessionStoreError> {
        sqlx::query(
            r#"
            update session_peer_spawns
            set state = 'failed', error = $2, updated_at = now()
            where id = $1 and state = 'reserved'
            "#,
        )
        .bind(id)
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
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

    /// Whether the session was started as someone's peer.
    pub async fn is_peer_session(&self, thread_key: &str) -> Result<bool, SessionStoreError> {
        Ok(sqlx::query_scalar(
            "select exists (select 1 from session_peer_spawns where child_thread_key = $1)",
        )
        .bind(thread_key)
        .fetch_one(&self.pool)
        .await?)
    }
}

/// Peers this parent has created. A failed attempt counts only if its peer
/// nevertheless ran (an ambiguous failure after the execution was enqueued).
async fn count_per_parent(
    tx: &mut Transaction<'_, Postgres>,
    parent_thread_key: &str,
    exclude_id: Option<i64>,
) -> Result<i64, SessionStoreError> {
    Ok(sqlx::query_scalar(
        r#"
        select count(*)
        from session_peer_spawns spawn
        where spawn.parent_thread_key = $1
          and ($2::bigint is null or spawn.id <> $2)
          and (spawn.state <> 'failed'
               or exists (select 1 from session_executions execution
                          where execution.thread_key = spawn.child_thread_key))
        "#,
    )
    .bind(parent_thread_key)
    .bind(exclude_id)
    .fetch_one(&mut **tx)
    .await?)
}

/// The principal's peers that currently hold a concurrency slot: any peer with
/// a queued or running execution (whatever its spawn state, so an ambiguous
/// failure cannot hide a live peer), plus fresh reservations still starting.
async fn count_active(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
    exclude_id: Option<i64>,
) -> Result<i64, SessionStoreError> {
    Ok(sqlx::query_scalar(
        r#"
        select count(*)
        from session_peer_spawns spawn
        where spawn.principal = $1
          and ($2::bigint is null or spawn.id <> $2)
          and (
            exists (select 1 from session_executions execution
                    where execution.thread_key = spawn.child_thread_key
                      and execution.status = any($3))
            or (spawn.state = 'reserved'
                and spawn.updated_at >= now() - make_interval(secs => $4))
          )
        "#,
    )
    .bind(principal)
    .bind(exclude_id)
    .bind(&ACTIVE_EXECUTION_STATUSES[..])
    .bind(PEER_SPAWN_RESERVATION_TTL_SECONDS as f64)
    .fetch_one(&mut **tx)
    .await?)
}
