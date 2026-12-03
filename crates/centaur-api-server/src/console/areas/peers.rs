//! `POST /api/v1/sandbox/peers`: a sandboxed turn starts one peer session.
//!
//! Everything that decides who the peer runs as comes from the authenticated
//! sandbox, never from the body: the principal is the token's live proxy
//! binding, and the parent is the session bound to the token's sandbox. The
//! principal's peer-spawn setting and limits are re-read on every request, so
//! turning spawning off takes effect immediately even though the token's
//! `sessions.spawn_peer` capability lasts until proxy-sync re-mints it.
//!
//! Admission itself runs while the principal and proxy rows are share-locked
//! in the Console, so a disable, a lowered limit or a proxy reassignment
//! cannot land between the final read and the peer starting: it waits for the
//! spawns being admitted, and every later spawn sees it.

use axum::{
    Json,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use centaur_console_db::{
    areas::automation as db,
    model::{self, ConsoleModel},
};
use centaur_session_core::HarnessType;
use centaur_session_runtime::{
    PeerSpawnPreparation, SessionRuntime, SessionRuntimeError, SpawnPeerDenial, SpawnPeerInput,
    SpawnPeerOutcome,
};
use centaur_session_sqlx::{PeerSpawnLimits, SessionStoreError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::warn;

use crate::{
    ApiError, AppState,
    auth::Capability,
    console::{
        guard::GuardedRoutes,
        http::{ConsoleError, DataPayload},
        sandbox::SandboxContext,
    },
};

/// Routes under `/api/v1/sandbox`.
pub(crate) fn sandbox(routes: GuardedRoutes) -> GuardedRoutes {
    routes
        .sandbox(
            "/peers",
            post(sandbox_spawn_peer),
            Capability::SessionsSpawnPeer,
        )
        .sandbox(
            "/peers/stop",
            post(sandbox_stop_peers),
            Capability::SessionsStopPeer,
        )
}

/// Require an explicit selection. An empty body must never stop every peer.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum StopPeersBody {
    One { execution_id: String },
    All { all: bool },
}

async fn sandbox_stop_peers(
    State(state): State<AppState>,
    context: SandboxContext,
    Json(body): Json<StopPeersBody>,
) -> Result<Response, ApiError> {
    let execution = match &body {
        StopPeersBody::All { all: true } => None,
        StopPeersBody::One { execution_id } if !execution_id.trim().is_empty() => {
            Some(execution_id.as_str())
        }
        _ => {
            return Err(ApiError::BadRequest(
                "select an execution_id or all=true".into(),
            ));
        }
    };
    let Some(proxy) = &context.proxy else {
        return Ok(unassigned());
    };
    let Some(principal_id) = proxy.principal_id else {
        return Ok(unassigned());
    };
    let runtime = state.runtime()?;
    let sandbox = &context.claims.sandbox_id;
    let Some(parent) = runtime.session_for_sandbox(sandbox).await? else {
        return Ok(unassigned());
    };
    let principal = model::Principal::oid(principal_id);
    let peers = runtime
        .stop_peers(&parent.thread_key, sandbox, &principal, execution)
        .await?;
    if execution.is_some() && peers.is_empty() {
        return Ok(denied(
            StatusCode::NOT_FOUND,
            "peer_not_found",
            "no such peer for this parent",
        ));
    }
    Ok(no_store(
        Json(DataPayload {
            data: json!({ "peers": peers }),
        })
        .into_response(),
    ))
}

/// A spawn request. It carries only the peer's content and the caller's
/// idempotency key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpawnPeerBody {
    idempotency_key: String,
    brief: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    harness_type: Option<HarnessType>,
    /// A model id or harness alias. Blank selects the default.
    #[serde(default)]
    model: Option<String>,
}

#[derive(Debug, Serialize)]
struct SpawnedPeerPayload {
    thread_key: String,
    execution_id: String,
    principal_id: String,
    parent_thread_key: String,
    replayed: bool,
}

/// Console marks sandbox responses `no-store`, as the other sandbox routes do.
fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// A refusal in Console's error envelope, with a stable `reason` (and, for a
/// limit, which one and its value) the overlay CLI reports.
fn denied(status: StatusCode, reason: &str, message: &str) -> Response {
    no_store(
        ConsoleError::new(status, message)
            .with_reason(reason)
            .into_response(),
    )
}

async fn sandbox_spawn_peer(
    State(state): State<AppState>,
    context: SandboxContext,
    Json(body): Json<SpawnPeerBody>,
) -> Result<Response, ApiError> {
    // A Code Mode tool-host token serves every principal and has no sandbox of
    // its own, so it has no parent session to spawn from.
    if context.proxy.is_none() || context.claims.sandbox_id.trim().is_empty() {
        return Ok(denied(
            StatusCode::FORBIDDEN,
            "no_parent_session",
            "peer spawning requires a session sandbox",
        ));
    }
    let console = state.console_session_db()?;
    let permissions = match context.principal_id() {
        Some(principal_id) => db::sandbox_permissions(&console, principal_id)
            .await
            .map_err(|error| ApiError::Internal(format!("failed to read principal: {error}")))?,
        None => None,
    };
    let Some(permissions) = permissions else {
        return Ok(unassigned());
    };
    let principal = &permissions.principal;
    let principal_oid = model::Principal::oid(principal.id);
    // With spawning off, only a replay is answered; every other outcome is
    // the disabled refusal.
    let enabled = principal.sandbox_peer_spawns_enabled;
    let refuse = |response: Response| {
        if enabled {
            response
        } else {
            spawning_disabled()
        }
    };

    let runtime = match state.runtime() {
        Ok(runtime) => runtime,
        Err(_) if !enabled => return Ok(spawning_disabled()),
        Err(error) => return Err(error),
    };
    let parent = match runtime
        .session_for_sandbox(&context.claims.sandbox_id)
        .await
    {
        Ok(parent) => parent,
        Err(_) if !enabled => return Ok(spawning_disabled()),
        Err(error) => return Err(error.into()),
    };
    let Some(parent) = parent else {
        return Ok(refuse(denied(
            StatusCode::FORBIDDEN,
            "no_parent_session",
            "no session is bound to this sandbox",
        )));
    };
    // The parent must run as the same principal the token acts for.
    let bound = parent.iron_control_principal.as_deref();
    let same_principal = bound.is_some_and(|bound| {
        bound == principal_oid || principal.foreign_id.as_deref() == Some(bound)
    });
    if !same_principal {
        return Ok(refuse(denied(
            StatusCode::FORBIDDEN,
            "parent_principal_mismatch",
            "the sandbox's session does not run as this principal",
        )));
    }

    // Re-read the proxy binding before creating anything: a reassignment
    // after authentication must not start a peer for the previous principal.
    // Admission checks it again under lock.
    let proxy_oid = context.claims.proxy_id.as_str();
    let still_bound = match centaur_console_db::find_console_proxy(&console, proxy_oid).await {
        Ok(proxy) => proxy.is_some_and(|proxy| proxy.principal_id == Some(principal.id)),
        Err(_) if !enabled => return Ok(spawning_disabled()),
        Err(error) => {
            return Err(ApiError::Internal(format!("failed to read proxy: {error}")));
        }
    };
    if !still_bound {
        return Ok(unassigned());
    }

    let input = SpawnPeerInput {
        principal: &principal_oid,
        parent_thread_key: &parent.thread_key,
        idempotency_key: body.idempotency_key.trim(),
        name: body
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty()),
        brief: &body.brief,
        harness_type: body.harness_type,
        model: body
            .model
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty()),
        limits: PeerSpawnLimits {
            max_active_per_principal: i64::from(principal.sandbox_peer_spawns_max_active),
            max_per_parent: i64::from(principal.sandbox_peer_spawns_max_per_parent),
        },
        sandbox_id: &context.claims.sandbox_id,
    };
    // With spawning off, only a replay is answered; a new spawn is refused.
    if !enabled {
        return replay_or_disabled(&runtime, input).await;
    }
    // A same-key request can commit at any point after step 1. Whatever this
    // one would be refused for (or found busy at) afterwards, a committed
    // replay is the answer instead.
    let attempt: Result<Response, ApiError> = async {
        // The pre-check uses the limits from the first, unlocked read. A limit
        // refusal is confirmed against the locked policy, and preparation runs
        // once more if the operator changed the limits meanwhile.
        let mut limits = input.limits;
        let mut confirmed = false;
        let prepared = loop {
            let attempt = SpawnPeerInput {
                limits,
                ..input.clone()
            };
            let preparation = match runtime.prepare_peer_spawn(attempt).await {
                Ok(preparation) => preparation,
                Err(error) if is_store_timeout(&error) => return Ok(spawn_busy()),
                Err(error) => return Err(error.into()),
            };
            match preparation {
                PeerSpawnPreparation::Ready(prepared) => break prepared,
                PeerSpawnPreparation::Decided(
                    outcome @ SpawnPeerOutcome::Denied(SpawnPeerDenial::Limit { .. }),
                ) if !confirmed => {
                    confirmed = true;
                    match locked_limits(&console, proxy_oid, principal.id).await {
                        Some(current) if current != limits => limits = current,
                        _ => return spawn_response(outcome),
                    }
                }
                PeerSpawnPreparation::Decided(outcome) => return spawn_response(outcome),
            }
        };

        // Admission, with the principal's policy and the proxy binding held
        // steady. The Console transaction only reads; it ends right after.
        let mut policy_tx = match console.begin().await {
            Ok(tx) => tx,
            Err(error) => return policy_lock_failed(&error),
        };
        if let Err(error) = sqlx::query("SET LOCAL lock_timeout = '5s'")
            .execute(&mut *policy_tx)
            .await
        {
            return policy_lock_failed(&error);
        }
        let policy = match centaur_console_db::lock_peer_spawn_policy(
            &mut policy_tx,
            proxy_oid,
            principal.id,
        )
        .await
        {
            Ok(policy) => policy,
            Err(centaur_console_db::Error::Database(error)) => return policy_lock_failed(&error),
            Err(error) => {
                return Err(ApiError::Internal(format!(
                    "failed to lock the peer-spawn policy: {error}"
                )));
            }
        };
        let Some(policy) = policy else {
            return Ok(unassigned());
        };
        if !policy.sandbox_peer_spawns_enabled {
            // Disabled since the first read. A same-key request may have
            // committed meanwhile, so a replay is still answered as one.
            if let Err(error) = policy_tx.rollback().await {
                warn!(%error, "failed to end the peer-spawn policy transaction");
            }
            return replay_or_disabled(&runtime, input.clone()).await;
        }
        // Bind the delegated identity to both the signed token and the current
        // proxy assignment. An earlier turn's token cannot borrow a new requester.
        let requester = policy.requester_principal_id.map(model::Principal::oid);
        if requester != context.claims.requester {
            return Ok(unassigned());
        }
        let outcome: Result<SpawnPeerOutcome, Option<ApiError>> = runtime
            .admit_peer_spawn(
                &prepared,
                requester.as_deref(),
                PeerSpawnLimits {
                    max_active_per_principal: i64::from(policy.sandbox_peer_spawns_max_active),
                    max_per_parent: i64::from(policy.sandbox_peer_spawns_max_per_parent),
                },
            )
            .await
            // The session side timed out waiting (5 s): busy, like a Console
            // lock timeout, so the caller can retry.
            .map_err(|error| (!is_store_timeout(&error)).then(|| ApiError::from(error)));
        // The Console transaction only read; ending it can't undo the admission,
        // so dispatch whatever happens to it.
        if let Err(error) = policy_tx.rollback().await {
            warn!(%error, "failed to end the peer-spawn policy transaction");
        }
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(None) => return Ok(spawn_busy()),
            Err(Some(error)) => return Err(error),
        };
        runtime.dispatch_peer_spawn(&prepared, &outcome).await;
        spawn_response(outcome)
    }
    .await;
    prefer_committed_replay(&runtime, input, attempt).await
}

/// A same-key request can commit at any point after the step-1 lookup, so a
/// refusal or busy response from later on is checked against a committed
/// replay, which is the answer instead. Errors are checked by the status they
/// answer with. A replay goes to any request with the same principal, parent,
/// key and content from the sandbox the parent is bound to now (the lookup
/// checks that binding). A binding or identity refusal (401, 403: a lost
/// proxy, a detached parent, a revoked principal) is never overridden, so it
/// is answered the same way whatever committed meanwhile.
pub(crate) async fn prefer_committed_replay(
    runtime: &SessionRuntime,
    input: SpawnPeerInput<'_>,
    attempt: Result<Response, ApiError>,
) -> Result<Response, ApiError> {
    let response = attempt.unwrap_or_else(IntoResponse::into_response);
    if !is_refusal(response.status()) {
        return Ok(response);
    }
    match runtime.replay_peer_spawn(input).await {
        Ok(Some(outcome @ SpawnPeerOutcome::Spawned(_))) => spawn_response(outcome),
        Ok(_) => Ok(response),
        Err(error) => {
            warn!(%error, "peer-spawn replay re-check failed; answering the refusal");
            Ok(response)
        }
    }
}

/// The principal's current limits, read under the Console policy lock, or
/// `None` when they can't be read (busy, unassigned, disabled, or an error):
/// a limit refusal then stands, and admission reads the policy again anyway.
async fn locked_limits(
    console: &sqlx::PgPool,
    proxy_oid: &str,
    principal_id: i64,
) -> Option<PeerSpawnLimits> {
    let mut tx = console.begin().await.ok()?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await
        .ok()?;
    let policy = centaur_console_db::lock_peer_spawn_policy(&mut tx, proxy_oid, principal_id)
        .await
        .ok()
        .flatten();
    let _ = tx.rollback().await;
    let policy = policy.filter(|policy| policy.sandbox_peer_spawns_enabled)?;
    Some(PeerSpawnLimits {
        max_active_per_principal: i64::from(policy.sandbox_peer_spawns_max_active),
        max_per_parent: i64::from(policy.sandbox_peer_spawns_max_per_parent),
    })
}

/// A Console lock (or Console pool connection) that couldn't be had in time
/// is a busy principal or proxy (an operator write, most likely), so the
/// caller can retry.
fn policy_lock_failed(error: &sqlx::Error) -> Result<Response, ApiError> {
    if is_timeout(error) || matches!(error, sqlx::Error::PoolTimedOut) {
        return Ok(spawn_busy());
    }
    Err(ApiError::Internal(format!(
        "failed to lock the peer-spawn policy: {error}"
    )))
}

/// With spawning off: the replay (or key conflict) for this request, else the
/// disabled refusal, including when the lookup fails. A replay creates
/// nothing; it may dispatch the already-admitted turn if that is still queued.
async fn replay_or_disabled(
    runtime: &SessionRuntime,
    input: SpawnPeerInput<'_>,
) -> Result<Response, ApiError> {
    match runtime.replay_peer_spawn(input).await {
        Ok(Some(outcome)) => spawn_response(outcome),
        Ok(None) | Err(_) => Ok(spawning_disabled()),
    }
}

/// A session-side wait that ran out during the pre-check or admission, both
/// of which take the principal's peer-spawn lock: a lock or statement timeout,
/// or no session pool connection within the pool's acquire timeout.
fn is_store_timeout(error: &SessionRuntimeError) -> bool {
    matches!(
        error,
        SessionRuntimeError::Store(SessionStoreError::Sqlx(sqlx))
            if is_timeout(sqlx) || matches!(sqlx, sqlx::Error::PoolTimedOut)
    )
}

/// A lock or statement timeout (`lock_timeout`, `statement_timeout`).
fn is_timeout(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .is_some_and(|code| code == "55P03" || code == "57014")
}

fn spawn_busy() -> Response {
    denied(
        StatusCode::SERVICE_UNAVAILABLE,
        "peer_spawn_busy",
        "peer spawning is busy for this principal; retry shortly",
    )
}

/// A refusal a committed replay overrides: a bad request (a harness that
/// can't run, or a request no committed replay can match anyway), a
/// conflict, an unsupported harness, a limit, or busy. Not 401 or 403, which
/// a replay doesn't outrank.
fn is_refusal(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::CONFLICT
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::SERVICE_UNAVAILABLE
    )
}

fn unassigned() -> Response {
    no_store(
        ConsoleError::new(
            StatusCode::UNAUTHORIZED,
            "sandbox token is no longer assigned",
        )
        .into_response(),
    )
}

fn spawning_disabled() -> Response {
    denied(
        StatusCode::FORBIDDEN,
        "spawn_peers_disabled",
        "peer spawning is disabled for this principal",
    )
}

fn spawn_response(outcome: SpawnPeerOutcome) -> Result<Response, ApiError> {
    Ok(match outcome {
        SpawnPeerOutcome::Spawned(peer) => {
            let status = if peer.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            let data = serde_json::to_value(SpawnedPeerPayload {
                thread_key: peer.thread_key.into_string(),
                execution_id: peer.execution_id,
                principal_id: peer.principal,
                parent_thread_key: peer.parent_thread_key,
                replayed: peer.replayed,
            })
            .map_err(|error| ApiError::Internal(error.to_string()))?;
            no_store((status, Json(DataPayload { data })).into_response())
        }
        SpawnPeerOutcome::Denied(SpawnPeerDenial::ParentNotBound) => denied(
            StatusCode::FORBIDDEN,
            "no_parent_session",
            "the sandbox is no longer bound to its session",
        ),
        SpawnPeerOutcome::Denied(SpawnPeerDenial::PeerOfPeer) => denied(
            StatusCode::FORBIDDEN,
            "peer_of_peer",
            "a peer cannot spawn peers",
        ),
        SpawnPeerOutcome::Denied(SpawnPeerDenial::HarnessNotSupported(harness)) => denied(
            StatusCode::UNPROCESSABLE_ENTITY,
            "harness_not_supported",
            &format!("peers cannot run on the {} harness", harness.as_ref()),
        ),
        SpawnPeerOutcome::Denied(SpawnPeerDenial::IdempotencyKeyConflict) => denied(
            StatusCode::CONFLICT,
            "idempotency_key_conflict",
            "this idempotency key was already used for a different peer",
        ),
        SpawnPeerOutcome::Denied(SpawnPeerDenial::Limit {
            limit,
            max,
            current,
        }) => no_store(
            ConsoleError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "peer limit reached: {} ({current} of {max})",
                    limit.as_str()
                ),
            )
            .with_details(json!({
                "reason": "limit_reached",
                "limit": limit.as_str(),
                "max": max,
                "current": current,
            }))
            .into_response(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replay_overrides_only_refusals_that_are_not_about_the_caller() {
        for status in [400, 409, 422, 429, 503] {
            assert!(
                is_refusal(StatusCode::from_u16(status).unwrap()),
                "{status}"
            );
        }
        for status in [200, 201, 401, 403, 404, 500] {
            assert!(
                !is_refusal(StatusCode::from_u16(status).unwrap()),
                "{status}"
            );
        }
    }
}
