//! `sessions.spawn_peer`: a sandboxed turn starts one peer session under its
//! own principal.
//!
//! The caller (api-rs) derives the principal and the parent session from the
//! authenticated sandbox and reads the principal's limits. A spawn then runs:
//!
//! 1. A replay check. A request already started under the same parent and
//!    idempotency key returns its peer, before any harness or limit check, so
//!    a later change to the parent (or the limits) never turns a replay into a
//!    refusal. The same key with different content is refused.
//! 2. A read-only admission check, so a refused spawn creates no session.
//! 3. The peer session and its brief, both idempotent and holding no slot.
//! 4. Admission and start in one transaction: under the principal's lock the
//!    limits are checked again and the peer's first execution is written with
//!    its spawn row. Nothing is ever reserved without being started, so no
//!    failure can leak, expire or release a slot.
//! 5. Dispatch of that queued execution. If dispatch fails, the queued row is
//!    still durable and orphan adoption runs it.
//!
//! In v1 a peer runs only that first turn: further executes on a peer session
//! are refused, so a finished peer cannot be re-activated outside admission.

use centaur_session_core::{HarnessType, MessageRole, Session, SessionMessageInput, ThreadKey};
use centaur_session_sqlx::{
    PeerExecutionSeed, PeerSpawn, PeerSpawnAdmission, PeerSpawnLimit, PeerSpawnLimits,
    PeerSpawnRequest,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{
    COMPONENT_SESSION_RUNTIME, ExecuteSessionInput, HarnessConflictPolicy, SessionRuntime,
    SessionRuntimeError, execution_metadata, persisted_execute_request,
};

/// The thread-key namespace for peer sessions.
pub const PEER_THREAD_KEY_PREFIX: &str = "peer:";
/// The peer brief's `client_message_id`; a retry re-appends the same message.
const PEER_BRIEF_MESSAGE_ID: &str = "peer-brief";
/// The peer's first execution's idempotency key, and the only execution a peer
/// session accepts in v1.
pub const PEER_EXECUTION_IDEMPOTENCY_KEY: &str = "peer-spawn";

/// One spawn, as derived by the caller. Nothing identifying here comes from
/// the request body except the idempotency key and the peer's content.
#[derive(Clone, Debug)]
pub struct SpawnPeerInput<'a> {
    /// The principal OID (`prn_…`) the sandbox token is bound to.
    pub principal: &'a str,
    /// The session whose sandbox made the request.
    pub parent_thread_key: &'a ThreadKey,
    pub idempotency_key: &'a str,
    pub name: Option<&'a str>,
    pub brief: &'a str,
    /// `None` runs the peer on the parent's harness.
    pub harness_type: Option<HarnessType>,
    pub limits: PeerSpawnLimits,
    /// The sandbox that asked, recorded on the peer for audit.
    pub sandbox_id: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpawnedPeer {
    pub thread_key: ThreadKey,
    pub execution_id: String,
    pub principal: String,
    pub parent_thread_key: String,
    /// The request was already started; no slot was consumed.
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpawnPeerDenial {
    /// The parent session is itself a peer.
    PeerOfPeer,
    /// The idempotency key was already used for a different request.
    IdempotencyKeyConflict,
    /// The peer would run on a harness whose turns the peer limits cannot
    /// count (`nanocode` turns run in the brain, with no execution row).
    HarnessNotSupported(HarnessType),
    Limit {
        limit: PeerSpawnLimit,
        max: i64,
        current: i64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpawnPeerOutcome {
    Spawned(SpawnedPeer),
    Denied(SpawnPeerDenial),
}

/// The peer's thread key: deterministic in the parent and the idempotency key,
/// so a replay addresses the same session and two parents never collide.
pub fn peer_thread_key(parent: &ThreadKey, idempotency_key: &str) -> ThreadKey {
    let mut hasher = Sha256::new();
    hasher.update(parent.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(idempotency_key.as_bytes());
    let digest = hex::encode(hasher.finalize());
    ThreadKey::parse(format!("{PEER_THREAD_KEY_PREFIX}{}", &digest[..32]))
        .expect("a prefixed hex digest is a valid thread key")
}

/// Whether a thread is a peer session.
pub fn is_peer_thread_key(thread_key: &ThreadKey) -> bool {
    thread_key.as_str().starts_with(PEER_THREAD_KEY_PREFIX)
}

/// The request as the caller sent it: a harness left to the parent is recorded
/// as unset, so the parent switching harness later does not change it.
fn request_digest(name: Option<&str>, brief: &str, harness: Option<&HarnessType>) -> String {
    let identity = json!([name, brief, harness.map(AsRef::<str>::as_ref)]);
    hex::encode(Sha256::digest(identity.to_string().as_bytes()))
}

/// Harnesses whose turns are execution rows the active-peer count can see.
fn countable_harness(harness: &HarnessType) -> bool {
    !matches!(harness, HarnessType::Nanocode)
}

impl SessionRuntime {
    /// The session a sandbox is bound to, or `None` when no session (or more
    /// than one) claims it.
    pub async fn session_for_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<Session>, SessionRuntimeError> {
        let keys = self.store.sessions_for_sandbox(sandbox_id).await?;
        let [key] = keys.as_slice() else {
            return Ok(None);
        };
        let thread_key = ThreadKey::parse(key.clone()).map_err(|error| {
            SessionRuntimeError::BadRequest(format!("invalid stored thread key: {error}"))
        })?;
        let session = self.store.get_session(&thread_key).await?;
        // The binding can move between the lookup and the read.
        Ok((session.sandbox_id.as_deref() == Some(sandbox_id)).then_some(session))
    }

    /// Admits and starts one peer. A denial is an outcome, not an error.
    pub async fn spawn_peer(
        &self,
        input: SpawnPeerInput<'_>,
    ) -> Result<SpawnPeerOutcome, SessionRuntimeError> {
        if input.idempotency_key.trim().is_empty() || input.idempotency_key.len() > 200 {
            return Err(SessionRuntimeError::BadRequest(
                "idempotency_key must be 1 to 200 bytes".to_owned(),
            ));
        }
        if input.brief.trim().is_empty() {
            return Err(SessionRuntimeError::BadRequest(
                "brief must not be empty".to_owned(),
            ));
        }
        let child = peer_thread_key(input.parent_thread_key, input.idempotency_key);
        let digest = request_digest(input.name, input.brief, input.harness_type.as_ref());

        // 1. A replay returns the started peer before anything else is checked.
        if let Some(existing) = self
            .store
            .find_peer_spawn(input.parent_thread_key.as_str(), input.idempotency_key)
            .await?
        {
            if existing.request_digest != digest
                || existing.spawn.principal != input.principal
                || existing.spawn.child_thread_key != child.as_str()
            {
                return Ok(SpawnPeerOutcome::Denied(
                    SpawnPeerDenial::IdempotencyKeyConflict,
                ));
            }
            return Ok(SpawnPeerOutcome::Spawned(spawned(
                &existing.spawn,
                child,
                true,
            )));
        }

        let parent = self.store.get_session(input.parent_thread_key).await?;
        let harness = input
            .harness_type
            .clone()
            .unwrap_or_else(|| parent.harness_type.clone());
        if !countable_harness(&harness) {
            return Ok(SpawnPeerOutcome::Denied(
                SpawnPeerDenial::HarnessNotSupported(harness),
            ));
        }
        self.admit_harness(&harness)?;
        let request = PeerSpawnRequest {
            principal: input.principal,
            parent_thread_key: input.parent_thread_key.as_str(),
            child_thread_key: child.as_str(),
            idempotency_key: input.idempotency_key,
            request_digest: &digest,
        };

        // 2. A refused spawn creates nothing.
        match self.store.check_peer_spawn(&request, input.limits).await? {
            PeerSpawnAdmission::Allowed => {}
            other => return Ok(self.admission_outcome(other, &input, child)),
        }

        // 3. The peer session and its brief: idempotent, and no slot yet.
        let metadata = json!({
            "peer": {
                "parent_thread_key": input.parent_thread_key.as_str(),
                "name": input.name,
                "sandbox_id": input.sandbox_id,
            }
        });
        let session = self
            .create_or_get_session_with_principal(
                &child,
                &harness,
                None,
                Some(metadata.clone()),
                HarnessConflictPolicy::Reject,
                Some(input.principal),
            )
            .await?
            .session;
        if !countable_harness(&session.harness_type) {
            return Ok(SpawnPeerOutcome::Denied(
                SpawnPeerDenial::HarnessNotSupported(session.harness_type),
            ));
        }
        let message = SessionMessageInput {
            client_message_id: Some(PEER_BRIEF_MESSAGE_ID.to_owned()),
            role: MessageRole::User,
            parts: vec![json!({ "type": "text", "text": input.brief })],
            metadata: json!({ "source": "session.spawn_peer" }),
        };
        // Appended without steering: nothing runs on the peer yet.
        let message_ids = self
            .store
            .append_messages(&child, std::slice::from_ref(&message))
            .await?;
        let message_id = message_ids.first().cloned().unwrap_or_default();
        let execute = ExecuteSessionInput {
            idempotency_key: Some(PEER_EXECUTION_IDEMPOTENCY_KEY.to_owned()),
            metadata: Some(metadata.clone()),
            input_lines: vec![peer_input_line(&child, &message, &message_id)],
            idle_timeout_ms: None,
            max_duration_ms: None,
        };

        // 4. Admission and start, atomically.
        let admission = self
            .store
            .admit_and_start_peer_spawn(
                &request,
                input.limits,
                PeerExecutionSeed {
                    idempotency_key: PEER_EXECUTION_IDEMPOTENCY_KEY,
                    metadata: execution_metadata(
                        Some(metadata),
                        None,
                        None,
                        self.persona_model(&session),
                    ),
                    request: persisted_execute_request(&execute)?,
                },
            )
            .await?;
        let (spawn, replayed) = match admission {
            PeerSpawnAdmission::Started(spawn) => (spawn, false),
            // A concurrent request with the same key started it first.
            PeerSpawnAdmission::Replayed(spawn) => (spawn, true),
            other => return Ok(self.admission_outcome(other, &input, child)),
        };

        // 5. Dispatch the queued execution. It is already durable: if dispatch
        // fails here, orphan adoption runs it.
        if let Err(error) = self.enqueue_session_execution(&child, execute).await {
            warn!(
                component = COMPONENT_SESSION_RUNTIME,
                event = "session_peer_spawn_dispatch_deferred",
                thread_key = %child,
                execution_id = %spawn.execution_id,
                %error,
                "peer execution is queued; dispatch is left to orphan adoption"
            );
        }
        info!(
            component = COMPONENT_SESSION_RUNTIME,
            event = "session_peer_spawned",
            parent_thread_key = %input.parent_thread_key,
            thread_key = %child,
            execution_id = %spawn.execution_id,
            replayed,
            "peer spawned"
        );
        Ok(SpawnPeerOutcome::Spawned(spawned(&spawn, child, replayed)))
    }

    fn admission_outcome(
        &self,
        admission: PeerSpawnAdmission,
        input: &SpawnPeerInput<'_>,
        child: ThreadKey,
    ) -> SpawnPeerOutcome {
        match admission {
            PeerSpawnAdmission::Started(spawn) | PeerSpawnAdmission::Replayed(spawn) => {
                SpawnPeerOutcome::Spawned(spawned(&spawn, child, true))
            }
            PeerSpawnAdmission::PeerOfPeer => SpawnPeerOutcome::Denied(SpawnPeerDenial::PeerOfPeer),
            PeerSpawnAdmission::KeyConflict => {
                SpawnPeerOutcome::Denied(SpawnPeerDenial::IdempotencyKeyConflict)
            }
            PeerSpawnAdmission::Denied {
                limit,
                max,
                current,
            } => {
                info!(
                    component = COMPONENT_SESSION_RUNTIME,
                    event = "session_peer_spawn_denied",
                    parent_thread_key = %input.parent_thread_key,
                    limit = limit.as_str(),
                    max,
                    current,
                    "peer spawn denied by limit"
                );
                SpawnPeerOutcome::Denied(SpawnPeerDenial::Limit {
                    limit,
                    max,
                    current,
                })
            }
            PeerSpawnAdmission::Allowed => {
                unreachable!("an allowed admission is started, not reported")
            }
        }
    }
}

fn spawned(spawn: &PeerSpawn, child: ThreadKey, replayed: bool) -> SpawnedPeer {
    SpawnedPeer {
        thread_key: child,
        execution_id: spawn.execution_id.clone(),
        principal: spawn.principal.clone(),
        parent_thread_key: spawn.parent_thread_key.clone(),
        replayed,
    }
}

/// The peer's first turn, in the same neutral user-line shape a steer uses;
/// the harness server translates it.
fn peer_input_line(
    thread_key: &ThreadKey,
    message: &SessionMessageInput,
    message_id: &str,
) -> String {
    json!({
        "type": "user",
        "thread_key": thread_key.as_str(),
        "trace_metadata": {
            "source": "session.spawn_peer",
            "message_id": message_id,
        },
        "client_user_message_id": message_id,
        "message": {
            "role": message.role.as_ref(),
            "content": message.parts.clone(),
        },
    })
    .to_string()
}
