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
//! 3. The peer session, idempotent and holding no slot.
//! 4. Admission and start in one transaction: under the principal's lock the
//!    parent's sandbox binding and the limits are checked again, and the
//!    peer's brief, its first execution and its spawn row are written
//!    together. Nothing is ever reserved without being started, so no failure
//!    can leak, expire or release a slot.
//! 5. Dispatch of that queued execution by its ID. If dispatch fails, the
//!    queued row is still durable and orphan adoption runs it.
//!
//! [`SessionRuntime::spawn_peer`] runs all five; api-rs runs 1 to 3, then 4
//! while it holds the Console's peer-spawn policy steady, then 5.
//!
//! A later board wake requires a fresh, admitted execution on the same peer.
//! The generic execute paths refuse
//! every peer session, orphan adoption runs only a peer's admitted execution,
//! and messages to a peer are stored but never forwarded as steers (a harness
//! runs a steer that lands as the turn ends as a new turn). So no peer
//! (started, refused or made by hand under the peer namespace) runs outside
//! admission.

use centaur_session_core::{
    ExecutionStatus, HarnessType, MessageRole, Session, SessionMessageInput, ThreadKey,
};
use centaur_session_sqlx::{
    PEER_DIGEST_PREFIX, PeerExecutionSeed, PeerSpawn, PeerSpawnAdmission, PeerSpawnLimit,
    PeerSpawnLimits, PeerSpawnRequest, SessionStoreError,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    COMPONENT_SESSION_RUNTIME, ExecuteSessionInput, HarnessConflictPolicy, SessionRuntime,
    SessionRuntimeError, execution_metadata, persisted_execute_request,
};

/// The thread-key namespace for peer sessions.
pub const PEER_THREAD_KEY_PREFIX: &str = "peer:";
/// The peer brief's `client_message_id`; a retry re-appends the same message.
const PEER_BRIEF_MESSAGE_ID: &str = "peer-brief";
/// The peer's admitted execution's idempotency key.
pub use centaur_session_sqlx::PEER_EXECUTION_IDEMPOTENCY_KEY;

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
    /// Optional model ID or harness alias for the peer turn.
    pub model: Option<&'a str>,
    pub limits: PeerSpawnLimits,
    /// The sandbox that asked. Admission checks that the parent is still
    /// bound to it, and the peer records it for audit.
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
    /// The parent session is no longer bound to the sandbox that asked.
    ParentNotBound,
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

const MAX_MODEL_LEN: usize = 200;

/// Whether a thread is a peer session.
pub fn is_peer_thread_key(thread_key: &ThreadKey) -> bool {
    thread_key.as_str().starts_with(PEER_THREAD_KEY_PREFIX)
}

/// The request as the caller sent it: a harness left to the parent is recorded
/// as unset, so the parent switching harness later does not change it. The
/// prefix tells these digests from the first release's.
fn request_digest(
    name: Option<&str>,
    brief: &str,
    harness: Option<&HarnessType>,
    model: Option<&str>,
) -> String {
    format!(
        "{PEER_DIGEST_PREFIX}{}",
        digest_body(name, brief, harness, model)
    )
}

/// The first release's digest: the same shape, unprefixed, over the harness
/// the request resolved to (as sent, or else the parent's at the time).
fn first_release_digest(
    name: Option<&str>,
    brief: &str,
    harness: &HarnessType,
    model: Option<&str>,
) -> String {
    digest_body(name, brief, Some(harness), model)
}

fn digest_body(
    name: Option<&str>,
    brief: &str,
    harness: Option<&HarnessType>,
    model: Option<&str>,
) -> String {
    let harness = harness.map(AsRef::<str>::as_ref);
    let identity = match model {
        Some(model) => json!([name, brief, harness, model]),
        None => json!([name, brief, harness]),
    };
    hex::encode(Sha256::digest(identity.to_string().as_bytes()))
}

/// Harnesses whose turns are execution rows the active-peer count can see.
fn countable_harness(harness: &HarnessType) -> bool {
    !matches!(harness, HarnessType::Nanocode)
}

/// A spawn that passed the replay and pre-admission checks, with its peer
/// session created and its first turn built, waiting for admission.
#[derive(Clone, Debug)]
pub struct PreparedPeerSpawn {
    principal: String,
    parent_thread_key: ThreadKey,
    parent_sandbox_id: String,
    idempotency_key: String,
    child: ThreadKey,
    digest: String,
    legacy_digest: String,
    brief: SessionMessageInput,
    brief_message_id: String,
    execute: ExecuteSessionInput,
    execution_metadata: Value,
    peer_metadata: Value,
}

/// The result of [`SessionRuntime::prepare_peer_spawn`].
#[derive(Clone, Debug)]
pub enum PeerSpawnPreparation {
    /// Ready for [`SessionRuntime::admit_peer_spawn`].
    Ready(Box<PreparedPeerSpawn>),
    /// Decided without admission: a replay, or a refusal.
    Decided(SpawnPeerOutcome),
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
        // The binding can move between the lookup and the read; admission
        // checks it again under lock.
        Ok((session.sandbox_id.as_deref() == Some(sandbox_id)).then_some(session))
    }

    pub async fn stop_peers(
        &self,
        parent: &ThreadKey,
        sandbox: &str,
        principal: &str,
        execution_id: Option<&str>,
    ) -> Result<Vec<centaur_session_sqlx::PeerStopResult>, SessionRuntimeError> {
        Ok(self
            .store
            .request_peer_stops(parent, sandbox, principal, execution_id)
            .await?)
    }

    /// Admits, starts and dispatches one peer, with the limits in `input`. A
    /// denial is an outcome, not an error. api-rs runs the three steps itself
    /// so it can hold the Console's peer-spawn policy steady across admission.
    pub async fn spawn_peer(
        &self,
        input: SpawnPeerInput<'_>,
    ) -> Result<SpawnPeerOutcome, SessionRuntimeError> {
        let limits = input.limits;
        let prepared = match self.prepare_peer_spawn(input).await? {
            PeerSpawnPreparation::Ready(prepared) => prepared,
            PeerSpawnPreparation::Decided(outcome) => return Ok(outcome),
        };
        let outcome = self.admit_peer_spawn(&prepared, None, limits).await?;
        self.dispatch_peer_spawn(&prepared, &outcome).await;
        Ok(outcome)
    }

    /// Steps 1 to 3: replay, the read-only checks, and the peer session.
    pub async fn prepare_peer_spawn(
        &self,
        input: SpawnPeerInput<'_>,
    ) -> Result<PeerSpawnPreparation, SessionRuntimeError> {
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
        let decided = |outcome| Ok(PeerSpawnPreparation::Decided(outcome));
        let denied = |denial| decided(SpawnPeerOutcome::Denied(denial));
        // Every peer is under the peer namespace, started or not.
        if is_peer_thread_key(input.parent_thread_key) {
            return denied(SpawnPeerDenial::PeerOfPeer);
        }
        let child = peer_thread_key(input.parent_thread_key, input.idempotency_key);
        let digest = request_digest(
            input.name,
            input.brief,
            input.harness_type.as_ref(),
            input.model,
        );

        // 1. A replay returns the started peer before anything else is checked.
        if let Some(outcome) = self.replay_peer_spawn(input.clone()).await? {
            return decided(outcome);
        }

        let parent = self.store.get_session(input.parent_thread_key).await?;
        let harness = input
            .harness_type
            .clone()
            .unwrap_or_else(|| parent.harness_type.clone());
        let legacy_digest = first_release_digest(input.name, input.brief, &harness, input.model);
        let request = PeerSpawnRequest {
            principal: input.principal,
            parent_thread_key: input.parent_thread_key.as_str(),
            parent_sandbox_id: input.sandbox_id,
            child_thread_key: child.as_str(),
            idempotency_key: input.idempotency_key,
            request_digest: &digest,
            legacy_request_digest: Some(&legacy_digest),
        };

        // 2. A refused spawn creates nothing.
        match self.store.check_peer_spawn(&request, input.limits).await? {
            PeerSpawnAdmission::Allowed => {}
            other => {
                let outcome =
                    admission_outcome(other, input.parent_thread_key.as_str(), child.clone());
                // A request that started between step 1 and this check is a
                // replay like any other: dispatch its turn if still queued.
                if let SpawnPeerOutcome::Spawned(peer) = &outcome {
                    self.dispatch_if_queued(&child, &peer.execution_id).await;
                }
                return decided(outcome);
            }
        }
        // Only a spawn the pre-check would admit is refused for its harness, so
        // a replay committed before the pre-check is answered as one. (api-rs
        // re-checks for one committed later before answering any refusal.)
        if !countable_harness(&harness) {
            return denied(SpawnPeerDenial::HarnessNotSupported(harness));
        }
        self.admit_harness(&harness)?;

        // 3. The peer session: idempotent, and no slot yet. Its brief is
        // written at admission, so only the admitted request's brief is stored.
        let metadata = json!({
            "peer": {
                "parent_thread_key": input.parent_thread_key.as_str(),
                "name": input.name,
                "sandbox_id": input.sandbox_id,
            }
        });
        let session = match self
            .create_or_get_session_with_principal(
                &child,
                &harness,
                None,
                Some(metadata.clone()),
                HarnessConflictPolicy::Reject,
                Some(input.principal),
            )
            .await
        {
            Ok(created) => created.session,
            // The deterministic child already exists on another harness: a
            // concurrent request, or an earlier refused one, used this key
            // for a different peer.
            Err(SessionRuntimeError::Store(SessionStoreError::HarnessConflict { .. })) => {
                return denied(SpawnPeerDenial::IdempotencyKeyConflict);
            }
            Err(error) => return Err(error),
        };
        // A persona can pin the child to another harness. The session it left
        // has no brief and no execution, and peer sessions run nothing but an
        // admitted turn, so it holds nothing.
        if !countable_harness(&session.harness_type) {
            return denied(SpawnPeerDenial::HarnessNotSupported(session.harness_type));
        }
        let brief = SessionMessageInput {
            client_message_id: Some(PEER_BRIEF_MESSAGE_ID.to_owned()),
            role: MessageRole::User,
            parts: vec![json!({ "type": "text", "text": input.brief })],
            metadata: json!({ "source": "session.spawn_peer" }),
        };
        let brief_message_id = format!("msg_{}", Uuid::new_v4().simple());
        let mut metadata = metadata;
        if let Some(model) = input.model {
            metadata["model"] = json!(model);
        }
        let execute = ExecuteSessionInput {
            idempotency_key: Some(PEER_EXECUTION_IDEMPOTENCY_KEY.to_owned()),
            metadata: Some(metadata.clone()),
            input_lines: vec![peer_input_line(
                &child,
                &brief,
                &brief_message_id,
                input.model,
            )],
            idle_timeout_ms: None,
            max_duration_ms: None,
        };
        let peer_metadata = metadata["peer"].clone();
        let execution_metadata = execution_metadata(
            Some(metadata),
            None,
            None,
            self.persona_model(&session),
            None,
        );
        Ok(PeerSpawnPreparation::Ready(Box::new(PreparedPeerSpawn {
            principal: input.principal.to_owned(),
            parent_thread_key: input.parent_thread_key.clone(),
            parent_sandbox_id: input.sandbox_id.to_owned(),
            idempotency_key: input.idempotency_key.to_owned(),
            child,
            digest,
            legacy_digest,
            brief,
            brief_message_id,
            execute,
            execution_metadata,
            peer_metadata,
        })))
    }

    /// Step 4: admission and start, atomically, with the limits the caller
    /// holds steady. The brief, the execution and the spawn row are written
    /// together, or nothing is.
    pub async fn admit_peer_spawn(
        &self,
        prepared: &PreparedPeerSpawn,
        requester_principal: Option<&str>,
        limits: PeerSpawnLimits,
    ) -> Result<SpawnPeerOutcome, SessionRuntimeError> {
        let request = PeerSpawnRequest {
            principal: &prepared.principal,
            parent_thread_key: prepared.parent_thread_key.as_str(),
            parent_sandbox_id: &prepared.parent_sandbox_id,
            child_thread_key: prepared.child.as_str(),
            idempotency_key: &prepared.idempotency_key,
            request_digest: &prepared.digest,
            legacy_request_digest: Some(&prepared.legacy_digest),
        };
        let admission = self
            .store
            .admit_and_start_peer_spawn(
                &request,
                limits,
                PeerExecutionSeed {
                    requester_principal,
                    brief: &prepared.brief,
                    brief_message_id: &prepared.brief_message_id,
                    peer_metadata: prepared.peer_metadata.clone(),
                    metadata: prepared.execution_metadata.clone(),
                    request: persisted_execute_request(&prepared.execute)?,
                },
            )
            .await?;
        Ok(match admission {
            PeerSpawnAdmission::Started(spawn) => {
                info!(
                    component = COMPONENT_SESSION_RUNTIME,
                    event = "session_peer_spawned",
                    parent_thread_key = %prepared.parent_thread_key,
                    thread_key = %prepared.child,
                    execution_id = %spawn.execution_id,
                    "peer spawned"
                );
                SpawnPeerOutcome::Spawned(spawned(&spawn, prepared.child.clone(), false))
            }
            other => admission_outcome(
                other,
                prepared.parent_thread_key.as_str(),
                prepared.child.clone(),
            ),
        })
    }

    /// Step 5: dispatch the peer's queued execution by its ID, from the
    /// request persisted at admission. A replay dispatches too while the
    /// execution is still queued, so a dispatch that failed after commit is
    /// retried without waiting for orphan adoption; the claim is atomic, so a
    /// second driver never runs the turn twice.
    pub async fn dispatch_peer_spawn(
        &self,
        prepared: &PreparedPeerSpawn,
        outcome: &SpawnPeerOutcome,
    ) {
        if let SpawnPeerOutcome::Spawned(peer) = outcome {
            self.dispatch_if_queued(&prepared.child, &peer.execution_id)
                .await;
        }
    }

    /// Step 1 alone: the started peer for this request, a key conflict, a
    /// parent no longer bound to the asking sandbox, or `None` when nothing
    /// was started under the key. api-rs answers a replay
    /// with it even after spawning is disabled: a replay creates nothing (it
    /// may dispatch the already-admitted turn if that is still queued).
    pub async fn replay_peer_spawn(
        &self,
        input: SpawnPeerInput<'_>,
    ) -> Result<Option<SpawnPeerOutcome>, SessionRuntimeError> {
        let Some(existing) = self
            .store
            .find_peer_spawn(input.parent_thread_key.as_str(), input.idempotency_key)
            .await?
        else {
            return Ok(None);
        };
        // A replay goes only to the sandbox the parent is bound to now, so a
        // detached sandbox can't be answered with its replacement's peer.
        let parent = self.store.get_session(input.parent_thread_key).await?;
        if parent.sandbox_id.as_deref() != Some(input.sandbox_id) {
            return Ok(Some(SpawnPeerOutcome::Denied(
                SpawnPeerDenial::ParentNotBound,
            )));
        }
        let child = peer_thread_key(input.parent_thread_key, input.idempotency_key);
        let digest = request_digest(
            input.name,
            input.brief,
            input.harness_type.as_ref(),
            input.model,
        );
        let same = existing.spawn.principal == input.principal
            && existing.spawn.child_thread_key == child.as_str()
            && (existing.request_digest == digest
                || self
                    .matches_first_release_digest(&input, &child, &existing.request_digest)
                    .await?);
        if !same {
            return Ok(Some(SpawnPeerOutcome::Denied(
                SpawnPeerDenial::IdempotencyKeyConflict,
            )));
        }
        self.dispatch_if_queued(&child, &existing.spawn.execution_id)
            .await;
        Ok(Some(SpawnPeerOutcome::Spawned(spawned(
            &existing.spawn,
            child,
            true,
        ))))
    }

    /// Wake admission and execution creation have already committed together.
    pub async fn dispatch_board_wake(
        &self,
        thread_key: &ThreadKey,
        execution_id: &str,
    ) -> Result<(), SessionRuntimeError> {
        if is_peer_thread_key(thread_key)
            && !self
                .store
                .is_admitted_peer_execution(thread_key.as_str(), execution_id)
                .await?
        {
            return Ok(());
        }
        self.dispatch_queued_execution(thread_key, execution_id)
            .await?;
        Ok(())
    }

    async fn dispatch_if_queued(&self, child: &ThreadKey, execution_id: &str) {
        let queued = match self
            .store
            .execution_for_idempotency_key(child, PEER_EXECUTION_IDEMPOTENCY_KEY)
            .await
        {
            Ok(execution) => execution.is_some_and(|execution| {
                execution.execution_id == execution_id
                    && execution.status == ExecutionStatus::Queued
            }),
            Err(error) => {
                warn!(
                    component = COMPONENT_SESSION_RUNTIME,
                    event = "session_peer_spawn_dispatch_deferred",
                    thread_key = %child,
                    execution_id,
                    %error,
                    "peer execution status unknown; dispatch is left to orphan adoption"
                );
                return;
            }
        };
        if !queued {
            return;
        }
        if let Err(error) = self.dispatch_queued_execution(child, execution_id).await {
            warn!(
                component = COMPONENT_SESSION_RUNTIME,
                event = "session_peer_spawn_dispatch_deferred",
                thread_key = %child,
                execution_id,
                %error,
                "peer execution is queued; dispatch is left to orphan adoption"
            );
        }
    }

    /// Whether a stored digest is the first release's digest of this request.
    /// Only unprefixed digests came from that release. It digested the
    /// harness the request resolved to: the one sent, or else the parent's at
    /// the time, which is the child's harness unless a persona pinned it, or
    /// the parent's current one unless the parent switched since.
    async fn matches_first_release_digest(
        &self,
        input: &SpawnPeerInput<'_>,
        child: &ThreadKey,
        stored: &str,
    ) -> Result<bool, SessionRuntimeError> {
        if stored.starts_with(PEER_DIGEST_PREFIX) {
            return Ok(false);
        }
        if let Some(harness) = input.harness_type.as_ref() {
            return Ok(
                first_release_digest(input.name, input.brief, harness, input.model) == stored,
            );
        }
        for thread_key in [child.clone(), input.parent_thread_key.clone()] {
            let harness = match self.store.get_session(&thread_key).await {
                Ok(session) => session.harness_type,
                Err(SessionStoreError::NotFound { .. }) => continue,
                Err(error) => return Err(error.into()),
            };
            if first_release_digest(input.name, input.brief, &harness, input.model) == stored {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn admission_outcome(
    admission: PeerSpawnAdmission,
    parent_thread_key: &str,
    child: ThreadKey,
) -> SpawnPeerOutcome {
    let denial = match admission {
        PeerSpawnAdmission::Started(spawn) | PeerSpawnAdmission::Replayed(spawn) => {
            return SpawnPeerOutcome::Spawned(spawned(&spawn, child, true));
        }
        PeerSpawnAdmission::PeerOfPeer => SpawnPeerDenial::PeerOfPeer,
        PeerSpawnAdmission::ParentUnbound => SpawnPeerDenial::ParentNotBound,
        PeerSpawnAdmission::KeyConflict => SpawnPeerDenial::IdempotencyKeyConflict,
        PeerSpawnAdmission::Denied {
            limit,
            max,
            current,
        } => {
            info!(
                component = COMPONENT_SESSION_RUNTIME,
                event = "session_peer_spawn_denied",
                parent_thread_key,
                limit = limit.as_str(),
                max,
                current,
                "peer spawn denied by limit"
            );
            SpawnPeerDenial::Limit {
                limit,
                max,
                current,
            }
        }
        PeerSpawnAdmission::Allowed => {
            unreachable!("an allowed admission is started, not reported")
        }
    };
    SpawnPeerOutcome::Denied(denial)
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
        let previous = format!("{PEER_DIGEST_PREFIX}{legacy}");
        assert_eq!(
            request_digest(Some("p"), "b", Some(&harness), None),
            previous
        );
        assert_eq!(first_release_digest(Some("p"), "b", &harness, None), legacy);
        assert_ne!(
            request_digest(Some("p"), "b", Some(&harness), Some("opus")),
            previous
        );
        assert_ne!(
            request_digest(Some("p"), "b", Some(&harness), Some("opus")),
            request_digest(Some("p"), "b", Some(&harness), Some("sonnet"))
        );
    }
}
