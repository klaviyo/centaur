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
//! In v1 a peer runs only that admitted turn: the generic execute paths refuse
//! every peer session, so no peer (started, refused or made by hand under the
//! peer namespace) runs outside admission.

use centaur_session_core::{HarnessType, MessageRole, Session, SessionMessageInput, ThreadKey};
use centaur_session_sqlx::{
    PeerExecutionSeed, PeerSpawn, PeerSpawnAdmission, PeerSpawnLimit, PeerSpawnLimits,
    PeerSpawnRequest, SessionStoreError,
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
    brief: SessionMessageInput,
    brief_message_id: String,
    execute: ExecuteSessionInput,
    execution_metadata: Value,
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
        let outcome = self.admit_peer_spawn(&prepared, limits).await?;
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
        let decided = |outcome| Ok(PeerSpawnPreparation::Decided(outcome));
        let denied = |denial| decided(SpawnPeerOutcome::Denied(denial));
        // Every peer is under the peer namespace, started or not.
        if is_peer_thread_key(input.parent_thread_key) {
            return denied(SpawnPeerDenial::PeerOfPeer);
        }
        let child = peer_thread_key(input.parent_thread_key, input.idempotency_key);
        let digest = request_digest(input.name, input.brief, input.harness_type.as_ref());

        // 1. A replay returns the started peer before anything else is checked.
        if let Some(existing) = self
            .store
            .find_peer_spawn(input.parent_thread_key.as_str(), input.idempotency_key)
            .await?
        {
            let same = existing.spawn.principal == input.principal
                && existing.spawn.child_thread_key == child.as_str()
                && (existing.request_digest == digest
                    || self
                        .matches_first_release_digest(&input, &child, &existing.request_digest)
                        .await?);
            if !same {
                return denied(SpawnPeerDenial::IdempotencyKeyConflict);
            }
            return decided(SpawnPeerOutcome::Spawned(spawned(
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
            return denied(SpawnPeerDenial::HarnessNotSupported(harness));
        }
        self.admit_harness(&harness)?;
        let request = PeerSpawnRequest {
            principal: input.principal,
            parent_thread_key: input.parent_thread_key.as_str(),
            parent_sandbox_id: input.sandbox_id,
            child_thread_key: child.as_str(),
            idempotency_key: input.idempotency_key,
            request_digest: &digest,
        };

        // 2. A refused spawn creates nothing.
        match self.store.check_peer_spawn(&request, input.limits).await? {
            PeerSpawnAdmission::Allowed => {}
            other => {
                return decided(admission_outcome(
                    other,
                    input.parent_thread_key.as_str(),
                    child,
                ));
            }
        }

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
        let execute = ExecuteSessionInput {
            idempotency_key: Some(PEER_EXECUTION_IDEMPOTENCY_KEY.to_owned()),
            metadata: Some(metadata.clone()),
            input_lines: vec![peer_input_line(&child, &brief, &brief_message_id)],
            idle_timeout_ms: None,
            max_duration_ms: None,
        };
        let execution_metadata =
            execution_metadata(Some(metadata), None, None, self.persona_model(&session));
        Ok(PeerSpawnPreparation::Ready(Box::new(PreparedPeerSpawn {
            principal: input.principal.to_owned(),
            parent_thread_key: input.parent_thread_key.clone(),
            parent_sandbox_id: input.sandbox_id.to_owned(),
            idempotency_key: input.idempotency_key.to_owned(),
            child,
            digest,
            brief,
            brief_message_id,
            execute,
            execution_metadata,
        })))
    }

    /// Step 4: admission and start, atomically, with the limits the caller
    /// holds steady. The brief, the execution and the spawn row are written
    /// together, or nothing is.
    pub async fn admit_peer_spawn(
        &self,
        prepared: &PreparedPeerSpawn,
        limits: PeerSpawnLimits,
    ) -> Result<SpawnPeerOutcome, SessionRuntimeError> {
        let request = PeerSpawnRequest {
            principal: &prepared.principal,
            parent_thread_key: prepared.parent_thread_key.as_str(),
            parent_sandbox_id: &prepared.parent_sandbox_id,
            child_thread_key: prepared.child.as_str(),
            idempotency_key: &prepared.idempotency_key,
            request_digest: &prepared.digest,
        };
        let admission = self
            .store
            .admit_and_start_peer_spawn(
                &request,
                limits,
                PeerExecutionSeed {
                    brief: &prepared.brief,
                    brief_message_id: &prepared.brief_message_id,
                    idempotency_key: PEER_EXECUTION_IDEMPOTENCY_KEY,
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

    /// Step 5: dispatch a newly started peer's queued execution by its ID,
    /// from the request persisted at admission. If dispatch fails the row is
    /// still durable and orphan adoption runs it. A replay dispatches nothing:
    /// the request that started the peer did.
    pub async fn dispatch_peer_spawn(
        &self,
        prepared: &PreparedPeerSpawn,
        outcome: &SpawnPeerOutcome,
    ) {
        let SpawnPeerOutcome::Spawned(peer) = outcome else {
            return;
        };
        if peer.replayed {
            return;
        }
        if let Err(error) = self
            .dispatch_queued_execution(&prepared.child, &peer.execution_id)
            .await
        {
            warn!(
                component = COMPONENT_SESSION_RUNTIME,
                event = "session_peer_spawn_dispatch_deferred",
                thread_key = %prepared.child,
                execution_id = %peer.execution_id,
                %error,
                "peer execution is queued; dispatch is left to orphan adoption"
            );
        }
    }

    /// Whether a stored digest is the first release's digest of this request.
    /// That release recorded the harness the peer resolved to rather than the
    /// harness as sent, so a request that left the harness to the parent is
    /// matched against the harness its peer was created on.
    async fn matches_first_release_digest(
        &self,
        input: &SpawnPeerInput<'_>,
        child: &ThreadKey,
        stored: &str,
    ) -> Result<bool, SessionRuntimeError> {
        if input.harness_type.is_some() {
            // Then both releases digest the same harness.
            return Ok(false);
        }
        let harness = match self.store.get_session(child).await {
            Ok(session) => session.harness_type,
            Err(SessionStoreError::NotFound { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        Ok(request_digest(input.name, input.brief, Some(&harness)) == stored)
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
