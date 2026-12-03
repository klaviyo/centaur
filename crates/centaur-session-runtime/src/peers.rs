//! `sessions.spawn_peer`: a sandboxed turn starts one peer session under its
//! own principal.
//!
//! The caller (api-rs) derives the principal and the parent session from the
//! authenticated sandbox and reads the principal's limits; this module admits
//! the spawn atomically and starts the peer. Every step that creates the peer
//! is idempotent (session create-or-get, message `client_message_id`, execution
//! `idempotency_key`), so a replay, or a retry after a partial failure,
//! converges on the same peer and the same execution.

use centaur_session_core::{HarnessType, MessageRole, Session, SessionMessageInput, ThreadKey};
use centaur_session_sqlx::{
    PeerSpawn, PeerSpawnAdmission, PeerSpawnLimit, PeerSpawnLimits, PeerSpawnRequest,
    PeerSpawnState,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{
    COMPONENT_SESSION_RUNTIME, ExecuteSessionInput, HarnessConflictPolicy, SessionRuntime,
    SessionRuntimeError,
};

/// The thread-key namespace for peer sessions.
pub const PEER_THREAD_KEY_PREFIX: &str = "peer:";
/// The peer brief's `client_message_id`; a retry re-appends the same message.
const PEER_BRIEF_MESSAGE_ID: &str = "peer-brief";
/// The peer's first execution's idempotency key.
const PEER_EXECUTION_IDEMPOTENCY_KEY: &str = "peer-spawn";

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
    /// The peer's model (an id or harness alias). `None` uses the harness
    /// default. A persona-pinned model still overrides it.
    pub model: Option<&'a str>,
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
    /// The request was already admitted; no slot was consumed.
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpawnPeerDenial {
    /// The parent session is itself a peer.
    PeerOfPeer,
    /// The idempotency key was already used for a different request.
    IdempotencyKeyConflict,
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

/// The longest model id a spawn accepts.
const MAX_MODEL_LEN: usize = 200;

fn request_digest(
    name: Option<&str>,
    brief: &str,
    harness: &HarnessType,
    model: Option<&str>,
) -> String {
    // A spawn without a model keeps its pre-model digest, so replays of
    // requests admitted before this field existed still match.
    let identity = match model {
        Some(model) => json!([name, brief, harness.as_ref(), model]),
        None => json!([name, brief, harness.as_ref()]),
    };
    hex::encode(Sha256::digest(identity.to_string().as_bytes()))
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
        Ok(Some(self.store.get_session(&thread_key).await?))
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
        if let Some(model) = input.model
            && (model.is_empty()
                || model.len() > MAX_MODEL_LEN
                || model.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(SessionRuntimeError::BadRequest(format!(
                "model must be 1 to {MAX_MODEL_LEN} bytes with no whitespace"
            )));
        }
        let parent = self.store.get_session(input.parent_thread_key).await?;
        let harness = input
            .harness_type
            .clone()
            .unwrap_or_else(|| parent.harness_type.clone());
        self.admit_harness(&harness)?;
        let child = peer_thread_key(input.parent_thread_key, input.idempotency_key);
        let digest = request_digest(input.name, input.brief, &harness, input.model);

        let admission = self
            .store
            .admit_peer_spawn(
                &PeerSpawnRequest {
                    principal: input.principal,
                    parent_thread_key: input.parent_thread_key.as_str(),
                    child_thread_key: child.as_str(),
                    idempotency_key: input.idempotency_key,
                    request_digest: &digest,
                },
                input.limits,
            )
            .await?;
        let (spawn, replayed) = match admission {
            PeerSpawnAdmission::Admitted(spawn) => (spawn, false),
            PeerSpawnAdmission::Replayed(spawn) => (spawn, true),
            PeerSpawnAdmission::PeerOfPeer => {
                return Ok(SpawnPeerOutcome::Denied(SpawnPeerDenial::PeerOfPeer));
            }
            PeerSpawnAdmission::KeyConflict => {
                return Ok(SpawnPeerOutcome::Denied(
                    SpawnPeerDenial::IdempotencyKeyConflict,
                ));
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
                return Ok(SpawnPeerOutcome::Denied(SpawnPeerDenial::Limit {
                    limit,
                    max,
                    current,
                }));
            }
        };
        if let (PeerSpawnState::Started, Some(execution_id)) =
            (spawn.state, spawn.execution_id.clone())
        {
            return Ok(SpawnPeerOutcome::Spawned(spawned(
                &spawn,
                child,
                execution_id,
                true,
            )));
        }

        match self.start_peer(&input, &child, &harness).await {
            Ok(execution_id) => {
                if let Err(error) = self
                    .store
                    .mark_peer_spawn_started(spawn.id, &execution_id)
                    .await
                {
                    // The peer is running. Its slot follows its execution, so a
                    // missed mark leaves the counts correct; only the row's
                    // state lags until a replay re-marks it.
                    warn!(
                        component = COMPONENT_SESSION_RUNTIME,
                        event = "session_peer_spawn_mark_started_failed",
                        thread_key = %child,
                        %error,
                        "failed to record a started peer"
                    );
                }
                info!(
                    component = COMPONENT_SESSION_RUNTIME,
                    event = "session_peer_spawned",
                    parent_thread_key = %input.parent_thread_key,
                    thread_key = %child,
                    execution_id,
                    replayed,
                    "peer spawned"
                );
                Ok(SpawnPeerOutcome::Spawned(spawned(
                    &spawn,
                    child,
                    execution_id,
                    replayed,
                )))
            }
            Err(error) => {
                // Release the reservation so a failed start does not hold a
                // slot. A retry with the same key re-admits the same peer.
                if let Err(mark_error) = self
                    .store
                    .mark_peer_spawn_failed(spawn.id, &error.to_string())
                    .await
                {
                    warn!(
                        component = COMPONENT_SESSION_RUNTIME,
                        event = "session_peer_spawn_mark_failed_failed",
                        thread_key = %child,
                        error = %mark_error,
                        "failed to release a peer reservation; it expires on its own"
                    );
                }
                Err(error)
            }
        }
    }

    async fn start_peer(
        &self,
        input: &SpawnPeerInput<'_>,
        child: &ThreadKey,
        harness: &HarnessType,
    ) -> Result<String, SessionRuntimeError> {
        let metadata = json!({
            "peer": {
                "parent_thread_key": input.parent_thread_key.as_str(),
                "name": input.name,
                "sandbox_id": input.sandbox_id,
            }
        });
        let mut execution_metadata = metadata.clone();
        if let Some(model) = input.model {
            execution_metadata["model"] = json!(model);
        }
        self.create_or_get_session_with_principal(
            child,
            harness,
            None,
            Some(metadata.clone()),
            HarnessConflictPolicy::Reject,
            Some(input.principal),
        )
        .await?;
        let message = SessionMessageInput {
            client_message_id: Some(PEER_BRIEF_MESSAGE_ID.to_owned()),
            role: MessageRole::User,
            parts: vec![json!({ "type": "text", "text": input.brief })],
            metadata: json!({ "source": "session.spawn_peer" }),
        };
        // Appended without steering: on a retry the peer may already be
        // running, and the deduplicated brief must not reach it again.
        let message_ids = self
            .store
            .append_messages(child, std::slice::from_ref(&message))
            .await?;
        let message_id = message_ids.first().cloned().unwrap_or_default();
        let execution = self
            .enqueue_session_execution(
                child,
                ExecuteSessionInput {
                    idempotency_key: Some(PEER_EXECUTION_IDEMPOTENCY_KEY.to_owned()),
                    metadata: Some(execution_metadata),
                    input_lines: vec![peer_input_line(child, &message, &message_id, input.model)],
                    idle_timeout_ms: None,
                    max_duration_ms: None,
                },
            )
            .await?;
        Ok(execution.execution_id)
    }
}

fn spawned(
    spawn: &PeerSpawn,
    child: ThreadKey,
    execution_id: String,
    replayed: bool,
) -> SpawnedPeer {
    SpawnedPeer {
        thread_key: child,
        execution_id,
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
    model: Option<&str>,
) -> String {
    let mut line = json!({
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
    });
    if let Some(model) = model {
        line["model"] = json!(model);
    }
    line.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brief() -> SessionMessageInput {
        SessionMessageInput {
            client_message_id: Some(PEER_BRIEF_MESSAGE_ID.to_owned()),
            role: MessageRole::User,
            parts: vec![json!({ "type": "text", "text": "brief" })],
            metadata: json!({}),
        }
    }

    #[test]
    fn peer_input_line_carries_the_requested_model() {
        let child = ThreadKey::parse("peer:abc".to_owned()).unwrap();
        let line: serde_json::Value =
            serde_json::from_str(&peer_input_line(&child, &brief(), "m1", Some("sonnet"))).unwrap();
        assert_eq!(line["model"], "sonnet");
        assert_eq!(line["type"], "user");

        let line: serde_json::Value =
            serde_json::from_str(&peer_input_line(&child, &brief(), "m1", None)).unwrap();
        assert!(line.get("model").is_none());
    }

    #[test]
    fn request_digest_keeps_model_less_digests_and_separates_models() {
        let harness = HarnessType::ClaudeCode;
        let legacy = hex::encode(Sha256::digest(
            json!([Some("p"), "b", harness.as_ref()])
                .to_string()
                .as_bytes(),
        ));
        assert_eq!(request_digest(Some("p"), "b", &harness, None), legacy);
        assert_ne!(
            request_digest(Some("p"), "b", &harness, Some("opus")),
            legacy
        );
        assert_ne!(
            request_digest(Some("p"), "b", &harness, Some("opus")),
            request_digest(Some("p"), "b", &harness, Some("sonnet"))
        );
    }
}
