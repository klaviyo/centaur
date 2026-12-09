//! Inbound doorbell wake endpoint for `centaur-watch` (`POST /api/watch/wake`).
//!
//! Implements the queued Centaur wake and ack contract:
//! - Verifies Standard Webhooks HMAC headers (`webhook-id`, `webhook-timestamp`,
//!   `webhook-signature`) and uses `webhook-id` as the execution
//!   `idempotency_key` so failed attempts can retry cleanly.
//! - Loads the existing session without creating one, verifies
//!   `session.iron_control_principal == wake.owner_principal` (`403` on
//!   mismatch), and checks that the session is not archived and its stored
//!   requester principal is still active (`410 Gone` so `centaur-watch` Reaps
//!   the Watch).
//! - Never mid-turn steers: returns `409 Conflict` with `Retry-After: 30` when
//!   the session already has an active execution (sandbox or `nanocode` brain).
//! - Deduplicates `(watch_id, ownership_version, pending_revision)`: active
//!   matches return `200`, already-completed matches re-ack (when `ack_mode` is
//!   `auto`) and return `200`, and prior failed/cancelled attempts run fresh.
//! - Carries forward the session's prior model and requester metadata, records
//!   a synthetic `user` message tagged with `source: "centaur.watch"` and a
//!   compact `summary`, and auto-acks on `session.execution_completed` when
//!   `ack_mode == "auto"`.

use std::{collections::BTreeSet, env, time::Duration};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use centaur_session_core::{MessageRole, Session, SessionMessageInput, SessionStatus, ThreadKey};
use centaur_session_runtime::{ExecuteSessionInput, SessionRuntime, SessionRuntimeError};
use centaur_session_sqlx::SessionStoreError;
use chrono::Utc;
use futures_util::StreamExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use tracing::{info, warn};
use uuid::Uuid;

use crate::{ApiError, AppState};

const MAX_WAKE_BODY_BYTES: usize = 1024 * 1024;
const WATCH_TOKEN_ISSUER: &str = "centaur-console";
const WATCH_TOKEN_AUDIENCE: &str = "centaur-watch";
const WATCH_ACK_JWT_TTL_SECS: i64 = 60;
const BUSY_RETRY_AFTER_SECS: u64 = 30;
const EXECUTION_WATCH_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const WATCH_ACK_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const REPLAY_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const WATCH_MESSAGE_SOURCE: &str = "centaur.watch";

#[derive(Clone, Debug)]
pub struct WatchWakeConfig {
    /// Standard Webhooks signing secret (`whsec_<base64>` or raw dev bytes).
    wake_signing_secret: String,
    /// Optional base URL of `centaur-watch` (e.g. `http://centaur-watch:8787`)
    /// used to post `/v1/watches/ack` once an execution completes cleanly.
    watch_url: Option<String>,
    /// HS256 signing secret shared with `centaur-watch` for minting short-lived
    /// `aud: "centaur-watch"` JWTs when posting `/v1/watches/ack`.
    watch_jwt_secret: Option<String>,
    /// Optional dev bearer fallback (used with `x-watch-principal`) when
    /// `watch_jwt_secret` is unset in local development.
    watch_dev_auth_token: Option<String>,
    http: reqwest::Client,
}

impl WatchWakeConfig {
    pub fn new(
        wake_signing_secret: String,
        watch_url: Option<String>,
        watch_jwt_secret: Option<String>,
        watch_dev_auth_token: Option<String>,
    ) -> Result<Self, String> {
        let wake_signing_secret = wake_signing_secret.trim().to_owned();
        if wake_signing_secret.is_empty() {
            return Err("CENTAUR_WATCH_WAKE_SIGNING_SECRET must not be empty".to_owned());
        }
        // Validate the secret up front so misconfiguration fails at startup.
        build_standard_webhook(&wake_signing_secret)?;
        let http = reqwest::Client::builder()
            .timeout(WATCH_ACK_HTTP_TIMEOUT)
            .build()
            .map_err(|error| format!("failed to build watch HTTP client: {error}"))?;
        Ok(Self {
            wake_signing_secret,
            watch_url: watch_url
                .map(|url| url.trim().trim_end_matches('/').to_owned())
                .filter(|url| !url.is_empty()),
            watch_jwt_secret: watch_jwt_secret
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            watch_dev_auth_token: watch_dev_auth_token
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            http,
        })
    }

    /// Loads Watch wake configuration from environment variables.
    /// Returns `Ok(None)` when `CENTAUR_WATCH_WAKE_SIGNING_SECRET` is unset,
    /// leaving `/api/watch/wake` unmounted (fail-closed).
    pub fn from_env() -> Result<Option<Self>, String> {
        let secret = env::var("CENTAUR_WATCH_WAKE_SIGNING_SECRET")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let Some(secret) = secret else {
            return Ok(None);
        };
        let watch_url = env::var("CENTAUR_WATCH_URL").ok();
        let watch_jwt_secret = env::var("CENTAUR_WATCH_JWT_SIGNING_SECRET")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| env::var("CENTAUR_JWT_SIGNING_SECRET").ok());
        let watch_dev_auth_token = env::var("CENTAUR_WATCH_DEV_AUTH_TOKEN").ok();
        Self::new(secret, watch_url, watch_jwt_secret, watch_dev_auth_token).map(Some)
    }

    fn verify_signature(&self, headers: &HeaderMap, raw_body: &[u8]) -> Result<(), ApiError> {
        let webhook = build_standard_webhook(&self.wake_signing_secret).map_err(|message| {
            ApiError::Internal(format!(
                "invalid CENTAUR_WATCH_WAKE_SIGNING_SECRET: {message}"
            ))
        })?;
        webhook
            .verify(raw_body, headers)
            .map_err(|_| ApiError::Unauthorized("invalid watch wake webhook signature".to_owned()))
    }
}

fn build_standard_webhook(secret: &str) -> Result<standardwebhooks::Webhook, String> {
    if let Some(encoded) = secret.strip_prefix("whsec_") {
        if encoded.is_empty() {
            return Err("whsec_ secret payload is empty".to_owned());
        }
        standardwebhooks::Webhook::new(secret)
            .map_err(|error| format!("invalid whsec_ Standard Webhooks secret: {error}"))
    } else {
        // Match `centaur-watch/src/wake.ts`, which treats non-`whsec_` secrets
        // as raw UTF-8 HMAC key material in local development.
        standardwebhooks::Webhook::from_bytes(secret.as_bytes().to_vec())
            .map_err(|error| format!("invalid Standard Webhooks secret bytes: {error}"))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AckMode {
    #[default]
    Auto,
    Manual,
}

impl AckMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct WakeHint {
    pub(crate) rev: u64,
    pub(crate) kind: String,
    #[serde(rename = "ref")]
    pub(crate) ref_value: Value,
    pub(crate) ts: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct WakePayload {
    pub(crate) watch_id: i64,
    pub(crate) resource_key: String,
    pub(crate) role: String,
    pub(crate) owner_thread: String,
    pub(crate) owner_principal: String,
    pub(crate) ownership_version: u64,
    pub(crate) pending_revision: u64,
    #[serde(default)]
    pub(crate) ack_mode: AckMode,
    #[serde(default)]
    pub(crate) hints: Vec<WakeHint>,
    #[serde(default)]
    pub(crate) hints_truncated: bool,
}

#[derive(Serialize)]
pub(crate) struct WakeAckResponse {
    ok: bool,
    delivery: &'static str,
    thread_key: String,
    execution_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
}

#[derive(Serialize)]
struct WatchAckJwtClaims<'a> {
    iss: &'static str,
    aud: &'static str,
    iat: i64,
    exp: i64,
    sub: &'a str,
}

#[derive(Clone, Debug, Default)]
struct InheritedSessionSettings {
    model: Option<String>,
    requester_principal: Option<String>,
    carried_metadata: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PriorTupleOutcome {
    Running(String),
    Completed(String),
    Retryable,
}

fn busy_response() -> Response {
    let mut response = (
        StatusCode::CONFLICT,
        Json(json!({
            "error": "session_busy",
            "retry_after_seconds": BUSY_RETRY_AFTER_SECS,
        })),
    )
        .into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_static("30"),
    );
    response
}

pub(crate) async fn handle_watch_wake(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let config = state
        .watch_wake()
        .cloned()
        .ok_or_else(|| ApiError::NotFound("watch wake endpoint is not configured".to_owned()))?;
    // Check runtime readiness before reading or verifying untrusted payloads,
    // matching the hand lease routes.
    let runtime = state.runtime()?;
    let pool = state.pool()?;

    if raw_body.len() > MAX_WAKE_BODY_BYTES {
        return Err(ApiError::PayloadTooLarge(
            "watch wake body exceeds 1 MiB limit".to_owned(),
        ));
    }

    config.verify_signature(&headers, &raw_body)?;

    let webhook_id = headers
        .get("webhook-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| ApiError::BadRequest("missing webhook-id header".to_owned()))?;

    let wake: WakePayload = serde_json::from_slice(&raw_body)
        .map_err(|error| ApiError::BadRequest(format!("invalid watch wake payload: {error}")))?;
    validate_wake_payload(&wake)?;

    let thread_key = ThreadKey::try_from(wake.owner_thread.clone())?;
    let session = match runtime.session(&thread_key).await {
        Ok(session) => session,
        Err(SessionRuntimeError::Store(SessionStoreError::NotFound { .. })) => {
            return Err(ApiError::Gone(format!(
                "watch target session '{thread_key}' no longer exists"
            )));
        }
        Err(error) => return Err(error.into()),
    };

    verify_session_ownership(&session, &wake)?;

    let inherited = load_inherited_settings(&pool, &thread_key).await?;
    if let Some(console_db) = state.console_db_optional()
        && !requester_is_active(&console_db, inherited.requester_principal.as_deref()).await?
    {
        return Err(ApiError::Gone(format!(
            "watch target session '{thread_key}' requester is no longer active"
        )));
    }

    // Deduplicate (watch_id, ownership_version, pending_revision) before
    // checking busyness so retries of an already-completed or already-running
    // wake tuple converge cleanly without spawning duplicate turns.
    match lookup_prior_tuple_outcome(&pool, &runtime, &thread_key, &session, &wake).await? {
        PriorTupleOutcome::Running(execution_id) => {
            if wake.ack_mode == AckMode::Auto {
                let is_brain = runtime.uses_nanocode_brain(&session);
                spawn_completion_ack(
                    runtime,
                    pool,
                    config,
                    thread_key.clone(),
                    execution_id.clone(),
                    wake,
                    is_brain,
                );
            }
            return Ok((
                StatusCode::OK,
                Json(WakeAckResponse {
                    ok: true,
                    delivery: "already_running",
                    thread_key: thread_key.to_string(),
                    execution_id,
                    status: Some("running".to_owned()),
                }),
            )
                .into_response());
        }
        PriorTupleOutcome::Completed(execution_id) => {
            if wake.ack_mode == AckMode::Auto
                && let Err(error) = send_watch_ack(&config, &wake).await
            {
                warn!(
                    component = "watch_wake",
                    event = "watch_reack_failed",
                    watch_id = wake.watch_id,
                    resource_key = %wake.resource_key,
                    execution_id = %execution_id,
                    %error,
                    "failed to re-acknowledge already-completed watch wake"
                );
            }
            return Ok((
                StatusCode::OK,
                Json(WakeAckResponse {
                    ok: true,
                    delivery: "already_completed",
                    thread_key: thread_key.to_string(),
                    execution_id,
                    status: Some("completed".to_owned()),
                }),
            )
                .into_response());
        }
        PriorTupleOutcome::Retryable => {}
    }

    // Queue-only: never mid-turn steer an active execution. Returning 409 Busy
    // keeps the Watch dirty in `centaur-watch` so further signals coalesce
    // until the active turn completes.
    if runtime.active_execution_id(&thread_key, &session).await?.is_some() {
        info!(
            component = "watch_wake",
            event = "watch_wake_busy",
            watch_id = wake.watch_id,
            resource_key = %wake.resource_key,
            role = %wake.role,
            thread_key = %thread_key,
            pending_revision = wake.pending_revision,
            "deferring watch wake because session has an active execution"
        );
        return Ok(busy_response());
    }

    let prompt = format_wake_prompt(&wake);
    let summary = format_wake_summary(&wake);
    let message_id = format!("msg_{}", Uuid::new_v4().simple());

    let mut exec_metadata = inherited.carried_metadata;
    if let Some(model) = inherited.model.as_deref() {
        exec_metadata.insert("model".to_owned(), json!(model));
    }
    exec_metadata.insert("source".to_owned(), json!(WATCH_MESSAGE_SOURCE));
    exec_metadata.insert("summary".to_owned(), json!(summary));
    exec_metadata.insert(
        "centaur_watch".to_owned(),
        json!({
            "watch_id": wake.watch_id,
            "resource_key": wake.resource_key,
            "role": wake.role,
            "owner_principal": wake.owner_principal,
            "ownership_version": wake.ownership_version,
            "pending_revision": wake.pending_revision,
            "ack_mode": wake.ack_mode.as_str(),
            "webhook_id": webhook_id,
        }),
    );

    let mut line = json!({
        "type": "user",
        "thread_key": thread_key.as_str(),
        "client_user_message_id": message_id,
        "trace_metadata": {
            "source": WATCH_MESSAGE_SOURCE,
            "watch_id": wake.watch_id,
            "resource_key": wake.resource_key,
            "role": wake.role,
            "pending_revision": wake.pending_revision,
            "webhook_id": webhook_id,
        },
        "message": {
            "role": "user",
            "content": [{ "type": "text", "text": prompt }],
        },
    });
    if let Some(model) = inherited.model.as_deref() {
        line["model"] = json!(model);
    }

    let execution = match runtime
        .enqueue_session_execution(
            &thread_key,
            ExecuteSessionInput {
                idempotency_key: Some(webhook_id.clone()),
                metadata: Some(Value::Object(exec_metadata)),
                input_lines: vec![line.to_string()],
                idle_timeout_ms: None,
                max_duration_ms: None,
            },
        )
        .await
    {
        Ok(execution) => execution,
        Err(SessionRuntimeError::Store(SessionStoreError::ExecutionActive { .. })) => {
            info!(
                component = "watch_wake",
                event = "watch_wake_busy_race",
                watch_id = wake.watch_id,
                resource_key = %wake.resource_key,
                role = %wake.role,
                thread_key = %thread_key,
                pending_revision = wake.pending_revision,
                "deferring watch wake after concurrent active execution conflict"
            );
            return Ok(busy_response());
        }
        Err(error) => return Err(error.into()),
    };

    // Record the synthetic user message only after execution admission succeeds
    // so a 409 Busy never leaves an orphan wake message in session history.
    let message_metadata = json!({
        "source": WATCH_MESSAGE_SOURCE,
        "summary": summary,
        "execution_id": execution.execution_id,
        "watch_id": wake.watch_id,
        "resource_key": wake.resource_key,
        "role": wake.role,
        "ownership_version": wake.ownership_version,
        "pending_revision": wake.pending_revision,
        "ack_mode": wake.ack_mode.as_str(),
        "hints": wake.hints,
        "hints_truncated": wake.hints_truncated,
    });
    let message_input = SessionMessageInput {
        client_message_id: Some(webhook_id),
        role: MessageRole::User,
        parts: vec![json!({ "type": "text", "text": prompt })],
        metadata: message_metadata,
    };
    if let Err(error) = runtime
        .record_messages_without_steering(&thread_key, &[message_input])
        .await
    {
        warn!(
            component = "watch_wake",
            event = "watch_wake_message_record_failed",
            thread_key = %thread_key,
            execution_id = %execution.execution_id,
            %error,
            "failed to persist synthetic watch wake message after execution enqueue"
        );
    }

    info!(
        component = "watch_wake",
        event = "watch_wake_enqueued",
        watch_id = wake.watch_id,
        resource_key = %wake.resource_key,
        role = %wake.role,
        thread_key = %thread_key,
        execution_id = %execution.execution_id,
        pending_revision = wake.pending_revision,
        ack_mode = wake.ack_mode.as_str(),
        "enqueued session execution for watch wake"
    );

    let is_brain = runtime.uses_nanocode_brain(&session);
    if is_brain {
        record_brain_lifecycle_event(
            &pool,
            &thread_key,
            "session.execution_started",
            json!({
                "execution_id": execution.execution_id,
                "thread_key": thread_key.as_str(),
                "metadata": {
                    "source": WATCH_MESSAGE_SOURCE,
                    "summary": summary,
                    "watch_id": wake.watch_id,
                    "resource_key": wake.resource_key,
                    "role": wake.role,
                    "ownership_version": wake.ownership_version,
                    "pending_revision": wake.pending_revision,
                    "ack_mode": wake.ack_mode.as_str(),
                },
            }),
        )
        .await;
    }

    if wake.ack_mode == AckMode::Auto || is_brain {
        spawn_completion_ack(
            runtime,
            pool,
            config,
            thread_key.clone(),
            execution.execution_id.clone(),
            wake,
            is_brain,
        );
    }

    Ok((
        StatusCode::OK,
        Json(WakeAckResponse {
            ok: true,
            delivery: "executed",
            thread_key: execution.thread_key.to_string(),
            execution_id: execution.execution_id,
            status: Some(execution.status.to_string()),
        }),
    )
        .into_response())
}

async fn load_inherited_settings(
    pool: &PgPool,
    thread_key: &ThreadKey,
) -> Result<InheritedSessionSettings, ApiError> {
    let row: Option<(Value, Option<Value>)> = sqlx::query_as(
        "select metadata, request
         from session_executions
         where thread_key = $1
         order by created_at desc, execution_id desc
         limit 1",
    )
    .bind(thread_key.as_str())
    .fetch_optional(pool)
    .await?;

    let Some((metadata, request)) = row else {
        return Ok(InheritedSessionSettings::default());
    };

    Ok(extract_inherited_settings(&metadata, request.as_ref()))
}

fn extract_inherited_settings(
    metadata: &Value,
    request: Option<&Value>,
) -> InheritedSessionSettings {
    let mut settings = InheritedSessionSettings::default();
    if let Some(obj) = metadata.as_object() {
        for key in [
            "requester_principal",
            "requester_principal_id",
            "requester_user_id",
            "requester_email",
            "requester_name",
            "requester_platform_user_id",
            "slack_user_id",
            "slack_team_id",
            "slack_channel_id",
            "linear_user_id",
            "discord_user_id",
            "teams_user_id",
            "reasoning",
            "effort",
            "provider",
        ] {
            if let Some(value) = obj.get(key)
                && !value.is_null()
            {
                settings.carried_metadata.insert(key.to_owned(), value.clone());
            }
        }
        settings.requester_principal = obj
            .get("requester_principal")
            .or_else(|| obj.get("requester_principal_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        settings.model = obj
            .get("model")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }

    if settings.model.is_none()
        && let Some(lines) = request
            .and_then(|req| req.get("input_lines"))
            .and_then(Value::as_array)
    {
        for raw_line in lines {
            if let Some(line_str) = raw_line.as_str()
                && let Ok(parsed) = serde_json::from_str::<Value>(line_str)
                && let Some(model) = parsed
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                settings.model = Some(model.to_owned());
                break;
            }
        }
    }

    settings
}

async fn requester_is_active(
    console_db: &PgPool,
    requester: Option<&str>,
) -> Result<bool, ApiError> {
    let Some(requester) = requester else {
        return Ok(true);
    };
    let Some(rid) = centaur_console_db::decode_oid("prn", requester) else {
        return Ok(false);
    };
    let active = sqlx::query_scalar::<_, i64>(
        "select p.id
         from principals p
         where p.id = $1
           and (p.console_user_id is null
                or exists(select 1 from users u where u.id = p.console_user_id and u.status = 'active'))",
    )
    .bind(rid)
    .fetch_optional(console_db)
    .await?
    .is_some();
    Ok(active)
}

async fn lookup_prior_tuple_outcome(
    pool: &PgPool,
    runtime: &SessionRuntime,
    thread_key: &ThreadKey,
    session: &Session,
    wake: &WakePayload,
) -> Result<PriorTupleOutcome, ApiError> {
    if !runtime.uses_nanocode_brain(session) {
        let row: Option<(String, String)> = sqlx::query_as(
            "select execution_id, status
             from session_executions
             where thread_key = $1
               and metadata->'centaur_watch'->>'watch_id' = $2
               and metadata->'centaur_watch'->>'ownership_version' = $3
               and metadata->'centaur_watch'->>'pending_revision' = $4
             order by created_at desc, execution_id desc
             limit 1",
        )
        .bind(thread_key.as_str())
        .bind(wake.watch_id.to_string())
        .bind(wake.ownership_version.to_string())
        .bind(wake.pending_revision.to_string())
        .fetch_optional(pool)
        .await?;

        return Ok(match row {
            Some((id, status)) if matches!(status.as_str(), "queued" | "running") => {
                PriorTupleOutcome::Running(id)
            }
            Some((id, status)) if status == "completed" => PriorTupleOutcome::Completed(id),
            _ => PriorTupleOutcome::Retryable,
        });
    }

    // `nanocode` sessions do not store rows in `session_executions`; recover
    // the prior execution_id from `session_messages.metadata` and inspect its
    // durable status in the brain.
    let prior_execution_id: Option<String> = sqlx::query_scalar(
        "select metadata->>'execution_id'
         from session_messages
         where thread_key = $1
           and metadata->>'source' = $2
           and metadata->>'watch_id' = $3
           and metadata->>'ownership_version' = $4
           and metadata->>'pending_revision' = $5
         order by created_at desc, message_id desc
         limit 1",
    )
    .bind(thread_key.as_str())
    .bind(WATCH_MESSAGE_SOURCE)
    .bind(wake.watch_id.to_string())
    .bind(wake.ownership_version.to_string())
    .bind(wake.pending_revision.to_string())
    .fetch_optional(pool)
    .await?
    .flatten();

    let Some(execution_id) = prior_execution_id else {
        return Ok(PriorTupleOutcome::Retryable);
    };

    if runtime.active_execution_id(thread_key, session).await?.as_deref()
        == Some(execution_id.as_str())
    {
        return Ok(PriorTupleOutcome::Running(execution_id));
    }

    if let Ok(Ok(Some("session.execution_completed"))) = tokio::time::timeout(
        REPLAY_CHECK_TIMEOUT,
        observe_execution_terminal(runtime, thread_key, &execution_id),
    )
    .await
    {
        return Ok(PriorTupleOutcome::Completed(execution_id));
    }

    Ok(PriorTupleOutcome::Retryable)
}

fn validate_wake_payload(wake: &WakePayload) -> Result<(), ApiError> {
    if wake.resource_key.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "watch wake 'resource_key' must be non-empty".to_owned(),
        ));
    }
    if wake.role.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "watch wake 'role' must be non-empty".to_owned(),
        ));
    }
    if wake.owner_thread.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "watch wake 'owner_thread' must be non-empty".to_owned(),
        ));
    }
    if wake.owner_principal.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "watch wake 'owner_principal' must be non-empty".to_owned(),
        ));
    }
    Ok(())
}

fn verify_session_ownership(session: &Session, wake: &WakePayload) -> Result<(), ApiError> {
    if session.status == SessionStatus::Archived {
        return Err(ApiError::Gone(format!(
            "watch target session '{}' is archived",
            session.thread_key
        )));
    }
    let Some(session_principal) = session.iron_control_principal.as_deref() else {
        return Err(ApiError::Forbidden(
            "target session has no bound principal".to_owned(),
        ));
    };
    if session_principal != wake.owner_principal {
        return Err(ApiError::Forbidden(
            "watch owner_principal does not match target session principal".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn format_wake_summary(wake: &WakePayload) -> String {
    let count = wake.hints.len();
    if count == 0 {
        return format!(
            "Watch update on {} ({}): rev {}",
            wake.resource_key, wake.role, wake.pending_revision
        );
    }
    let kinds: Vec<&str> = wake
        .hints
        .iter()
        .map(|hint| hint.kind.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(3)
        .collect();
    let noun = if count == 1 { "hint" } else { "hints" };
    format!(
        "Watch update on {} ({}): {} ({} {})",
        wake.resource_key,
        wake.role,
        kinds.join(", "),
        count,
        noun
    )
}

pub(crate) fn format_wake_prompt(wake: &WakePayload) -> String {
    let mut lines = vec![
        format!(
            "[centaur-watch doorbell] Resource `{}` changed (role: `{}`, revision: {}, ownership_version: {}, ack_mode: `{}`).",
            wake.resource_key,
            wake.role,
            wake.pending_revision,
            wake.ownership_version,
            wake.ack_mode.as_str()
        ),
        String::new(),
        "Pointer hints since your last ack:".to_owned(),
    ];
    if wake.hints.is_empty() {
        lines.push("- (none)".to_owned());
    } else {
        for hint in &wake.hints {
            let ref_display = match &hint.ref_value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            lines.push(format!("- rev {} ({}): {}", hint.rev, hint.kind, ref_display));
        }
    }
    if wake.hints_truncated {
        lines.push(
            "(Note: hint list was truncated; inspect full current state on the resource.)"
                .to_owned(),
        );
    }
    lines.push(String::new());
    if wake.ack_mode == AckMode::Manual {
        lines.push(format!(
            "Fetch the latest live state using your own tools, inspect what changed, act or respond as needed, and acknowledge revision {} (ownership_version {}) when finished.",
            wake.pending_revision, wake.ownership_version
        ));
    } else {
        lines.push(
            "Fetch the latest live state using your own tools, inspect what changed, and act or respond as needed."
                .to_owned(),
        );
    }
    lines.join("\n")
}

async fn record_brain_lifecycle_event(
    pool: &PgPool,
    thread_key: &ThreadKey,
    event_type: &str,
    payload: Value,
) {
    // `nanocode` turns have no `session_executions` row (FK on
    // `session_events.execution_id`), so `execution_id` is stored in `payload`
    // and notified on `session_events` for the generic principal feed.
    let result = sqlx::query(
        "with inserted as (
             insert into session_events (thread_key, execution_id, event_type, payload)
             values ($1, null, $2, $3)
             returning event_id
         )
         select pg_notify('session_events', $1 || ':' || event_id::text) from inserted",
    )
    .bind(thread_key.as_str())
    .bind(event_type)
    .bind(payload)
    .execute(pool)
    .await;
    if let Err(error) = result {
        warn!(
            component = "watch_wake",
            event = "watch_brain_lifecycle_mirror_failed",
            thread_key = %thread_key,
            event_type,
            %error,
            "failed to mirror nanocode watch lifecycle event"
        );
    }
}

fn spawn_completion_ack(
    runtime: SessionRuntime,
    pool: PgPool,
    config: WatchWakeConfig,
    thread_key: ThreadKey,
    execution_id: String,
    wake: WakePayload,
    mirror_brain_terminal: bool,
) {
    let should_ack = config.watch_url.is_some() && wake.ack_mode == AckMode::Auto;
    if !should_ack && !mirror_brain_terminal {
        return;
    }
    tokio::spawn(async move {
        let observed = tokio::time::timeout(
            EXECUTION_WATCH_TIMEOUT,
            observe_execution_terminal(&runtime, &thread_key, &execution_id),
        )
        .await;
        match observed {
            Ok(Ok(Some("session.execution_completed"))) => {
                if mirror_brain_terminal {
                    record_brain_lifecycle_event(
                        &pool,
                        &thread_key,
                        "session.execution_completed",
                        json!({
                            "execution_id": execution_id,
                            "thread_key": thread_key.as_str(),
                        }),
                    )
                    .await;
                }
                if should_ack && let Err(error) = send_watch_ack(&config, &wake).await {
                    warn!(
                        component = "watch_wake",
                        event = "watch_ack_failed",
                        watch_id = wake.watch_id,
                        resource_key = %wake.resource_key,
                        execution_id = %execution_id,
                        %error,
                        "failed to acknowledge completed watch wake"
                    );
                }
            }
            Ok(Ok(Some(terminal))) => {
                if mirror_brain_terminal {
                    record_brain_lifecycle_event(
                        &pool,
                        &thread_key,
                        terminal,
                        json!({
                            "execution_id": execution_id,
                            "thread_key": thread_key.as_str(),
                        }),
                    )
                    .await;
                }
                info!(
                    component = "watch_wake",
                    event = "watch_ack_skipped_non_success",
                    watch_id = wake.watch_id,
                    resource_key = %wake.resource_key,
                    execution_id = %execution_id,
                    terminal_event = terminal,
                    "skipping watch ack because execution did not complete cleanly"
                );
            }
            Ok(Ok(None)) => {
                warn!(
                    component = "watch_wake",
                    event = "watch_ack_stream_ended_without_terminal",
                    watch_id = wake.watch_id,
                    resource_key = %wake.resource_key,
                    execution_id = %execution_id,
                    "session event stream ended before a terminal execution event"
                );
            }
            Ok(Err(error)) => {
                warn!(
                    component = "watch_wake",
                    event = "watch_ack_stream_error",
                    watch_id = wake.watch_id,
                    resource_key = %wake.resource_key,
                    execution_id = %execution_id,
                    %error,
                    "failed while observing session execution for watch ack"
                );
            }
            Err(_) => {
                warn!(
                    component = "watch_wake",
                    event = "watch_ack_timeout",
                    watch_id = wake.watch_id,
                    resource_key = %wake.resource_key,
                    execution_id = %execution_id,
                    "timed out waiting for watch wake execution completion"
                );
            }
        }
    });
}

async fn observe_execution_terminal(
    runtime: &SessionRuntime,
    thread_key: &ThreadKey,
    execution_id: &str,
) -> Result<Option<&'static str>, SessionRuntimeError> {
    let mut stream = runtime
        .stream_events(thread_key, 0, Some(execution_id))
        .await?;
    while let Some(item) = stream.next().await {
        let event = item?;
        match event.event_type.as_str() {
            "session.execution_completed" => return Ok(Some("session.execution_completed")),
            "session.execution_failed" => return Ok(Some("session.execution_failed")),
            "session.execution_cancelled" => return Ok(Some("session.execution_cancelled")),
            _ => {}
        }
    }
    Ok(None)
}

fn mint_watch_ack_jwt(secret: &str, principal: &str, now_sec: i64) -> Result<String, String> {
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some("JWT".to_owned());
    let claims = WatchAckJwtClaims {
        iss: WATCH_TOKEN_ISSUER,
        aud: WATCH_TOKEN_AUDIENCE,
        iat: now_sec,
        exp: now_sec + WATCH_ACK_JWT_TTL_SECS,
        sub: principal,
    };
    let key = EncodingKey::from_secret(secret.as_bytes())
        .map_err(|error| format!("invalid watch JWT secret: {error}"))?;
    encode(&header, &claims, &key).map_err(|error| format!("watch JWT encoding failed: {error}"))
}

async fn send_watch_ack(config: &WatchWakeConfig, wake: &WakePayload) -> Result<(), String> {
    let Some(watch_url) = config.watch_url.as_deref() else {
        return Ok(());
    };
    let mut request = config.http.post(format!("{watch_url}/v1/watches/ack"));
    if let Some(jwt_secret) = config.watch_jwt_secret.as_deref() {
        let token = mint_watch_ack_jwt(jwt_secret, &wake.owner_principal, Utc::now().timestamp())?;
        request = request.bearer_auth(token);
    } else if let Some(dev_token) = config.watch_dev_auth_token.as_deref() {
        request = request
            .bearer_auth(dev_token)
            .header("x-watch-principal", &wake.owner_principal);
    } else {
        return Err(
            "CENTAUR_WATCH_JWT_SIGNING_SECRET (or CENTAUR_WATCH_DEV_AUTH_TOKEN) is required to ack watches"
                .to_owned(),
        );
    }

    let response = request
        .json(&json!({
            "resource_key": wake.resource_key,
            "role": wake.role,
            "revision": wake.pending_revision,
            "ownership_version": wake.ownership_version,
        }))
        .send()
        .await
        .map_err(|error| format!("POST /v1/watches/ack transport error: {error}"))?;

    let status = response.status();
    if status.is_success() {
        info!(
            component = "watch_wake",
            event = "watch_ack_succeeded",
            watch_id = wake.watch_id,
            resource_key = %wake.resource_key,
            role = %wake.role,
            revision = wake.pending_revision,
            ownership_version = wake.ownership_version,
            "acknowledged watch wake revision"
        );
        return Ok(());
    }
    if status == StatusCode::CONFLICT || status == StatusCode::NOT_FOUND {
        info!(
            component = "watch_wake",
            event = "watch_ack_fenced_or_reaped",
            watch_id = wake.watch_id,
            resource_key = %wake.resource_key,
            status = status.as_u16(),
            "watch ack skipped by centaur-watch due to fencing or reap"
        );
        return Ok(());
    }
    let body = response.text().await.unwrap_or_default();
    Err(format!(
        "POST /v1/watches/ack returned HTTP {}: {}",
        status.as_u16(),
        body.chars().take(256).collect::<String>()
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::{
        Router,
        body::Body,
        extract::State,
        http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
        routing::post,
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use centaur_session_core::{HarnessType, Session, SessionStatus, ThreadKey};
    use chrono::Utc;
    use hmac::{Hmac, KeyInit, Mac};
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
    use serde_json::{Value, json};
    use sha2::Sha256;
    use tokio::sync::oneshot;
    use tower::ServiceExt;

    use crate::{ApiAuthConfig, AppState, build_router_with_app_state};

    use super::{
        AckMode, WATCH_TOKEN_AUDIENCE, WATCH_TOKEN_ISSUER, WakeHint, WakePayload, WatchWakeConfig,
        busy_response, extract_inherited_settings, format_wake_prompt, format_wake_summary,
        send_watch_ack, verify_session_ownership,
    };

    fn sign_standard_webhook(secret: &str, webhook_id: &str, ts: i64, body: &[u8]) -> String {
        let key_bytes = match secret.strip_prefix("whsec_") {
            Some(encoded) => STANDARD.decode(encoded).unwrap(),
            None => secret.as_bytes().to_vec(),
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(&key_bytes).unwrap();
        mac.update(webhook_id.as_bytes());
        mac.update(b".");
        mac.update(ts.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
    }

    fn sample_wake() -> WakePayload {
        WakePayload {
            watch_id: 7,
            resource_key: "github:org/repo#42".to_owned(),
            role: "author".to_owned(),
            owner_thread: "slack:C123:1700000000.000100".to_owned(),
            owner_principal: "prn_alice".to_owned(),
            ownership_version: 3,
            pending_revision: 5,
            ack_mode: AckMode::Auto,
            hints: vec![WakeHint {
                rev: 5,
                kind: "pr_comment".to_owned(),
                ref_value: json!("comment:9911"),
                ts: "2026-12-08T00:00:00Z".to_owned(),
            }],
            hints_truncated: false,
        }
    }

    fn sample_session(principal: Option<&str>, status: SessionStatus) -> Session {
        let now = time::OffsetDateTime::now_utc();
        Session {
            thread_key: ThreadKey::parse("slack:C123:1700000000.000100").unwrap(),
            title: None,
            sandbox_id: None,
            sandbox_capabilities: None,
            harness_type: HarnessType::Codex,
            harness_thread_id: None,
            persona_id: None,
            status,
            iron_control_principal: principal.map(str::to_owned),
            proxy_labels: BTreeMap::new(),
            sandbox_last_active_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn verifies_whsec_and_raw_standard_webhook_signatures() {
        let whsec = format!("whsec_{}", STANDARD.encode(b"super-secret-wake-key"));
        for secret in [whsec.as_str(), "dev-raw-secret-key"] {
            let config = WatchWakeConfig::new(secret.to_owned(), None, None, None).unwrap();
            let body = br#"{"watch_id":1}"#;
            let ts = Utc::now().timestamp();
            let sig = sign_standard_webhook(secret, "msg_abc123", ts, body);

            let mut headers = HeaderMap::new();
            headers.insert("webhook-id", HeaderValue::from_static("msg_abc123"));
            headers.insert(
                "webhook-timestamp",
                HeaderValue::from_str(&ts.to_string()).unwrap(),
            );
            headers.insert("webhook-signature", HeaderValue::from_str(&sig).unwrap());

            assert!(config.verify_signature(&headers, body).is_ok());
            assert!(config.verify_signature(&headers, b"tampered").is_err());

            let mut missing = headers.clone();
            missing.remove("webhook-signature");
            assert!(config.verify_signature(&missing, body).is_err());
        }
    }

    #[test]
    fn enforces_session_principal_and_archived_state() {
        let wake = sample_wake();

        let matched = sample_session(Some("prn_alice"), SessionStatus::Idle);
        assert!(verify_session_ownership(&matched, &wake).is_ok());

        let wrong_principal = sample_session(Some("prn_bob"), SessionStatus::Idle);
        assert!(matches!(
            verify_session_ownership(&wrong_principal, &wake),
            Err(crate::ApiError::Forbidden(_))
        ));

        let no_principal = sample_session(None, SessionStatus::Idle);
        assert!(matches!(
            verify_session_ownership(&no_principal, &wake),
            Err(crate::ApiError::Forbidden(_))
        ));

        let archived = sample_session(Some("prn_alice"), SessionStatus::Archived);
        assert!(matches!(
            verify_session_ownership(&archived, &wake),
            Err(crate::ApiError::Gone(_))
        ));
    }

    #[test]
    fn formats_pointer_only_doorbell_prompt_and_compact_summary() {
        let mut wake = sample_wake();
        wake.hints_truncated = true;
        let prompt = format_wake_prompt(&wake);
        assert!(prompt.contains("[centaur-watch doorbell]"));
        assert!(prompt.contains("github:org/repo#42"));
        assert!(prompt.contains("ack_mode: `auto`"));
        assert!(prompt.contains("rev 5 (pr_comment): comment:9911"));
        assert!(prompt.contains("truncated"));

        let summary = format_wake_summary(&wake);
        assert_eq!(
            summary,
            "Watch update on github:org/repo#42 (author): pr_comment (1 hint)"
        );

        wake.ack_mode = AckMode::Manual;
        let manual_prompt = format_wake_prompt(&wake);
        assert!(manual_prompt.contains("ack_mode: `manual`"));
        assert!(manual_prompt.contains("acknowledge revision 5 (ownership_version 3)"));
    }

    #[test]
    fn inherits_model_and_requester_from_prior_execution() {
        let meta = json!({
            "requester_principal": "prn_user_1",
            "slack_user_id": "U123",
            "reasoning": "high",
            "unrelated_key": "ignored"
        });
        let req = json!({
            "input_lines": [
                json!({"type": "user", "model": "claude-opus-5-5", "text": "hello"}).to_string()
            ]
        });
        let inherited = extract_inherited_settings(&meta, Some(&req));
        assert_eq!(inherited.model.as_deref(), Some("claude-opus-5-5"));
        assert_eq!(inherited.requester_principal.as_deref(), Some("prn_user_1"));
        assert_eq!(inherited.carried_metadata.get("slack_user_id"), Some(&json!("U123")));
        assert_eq!(inherited.carried_metadata.get("reasoning"), Some(&json!("high")));
        assert!(!inherited.carried_metadata.contains_key("unrelated_key"));
    }

    #[test]
    fn busy_response_returns_409_with_retry_after() {
        let response = busy_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response.headers().get(header::RETRY_AFTER).and_then(|v| v.to_str().ok()),
            Some("30")
        );
    }

    #[test]
    fn wake_payload_defaults_ack_mode_to_auto() {
        let raw = json!({
            "watch_id": 1,
            "resource_key": "github:org/repo#1",
            "role": "author",
            "owner_thread": "slack:C1:1",
            "owner_principal": "prn_1",
            "ownership_version": 1,
            "pending_revision": 1
        });
        let parsed: WakePayload = serde_json::from_value(raw).unwrap();
        assert_eq!(parsed.ack_mode, AckMode::Auto);
    }

    #[tokio::test]
    async fn watch_wake_route_is_absent_when_unconfigured_and_503_before_ready() {
        let auth = ApiAuthConfig::testing("test-secret");
        let disabled_app = build_router_with_app_state(AppState::unready(auth.clone()));
        let res = disabled_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/watch/wake")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let watch_cfg =
            WatchWakeConfig::new("dev-secret".to_owned(), None, None, None).unwrap();
        let unready_app =
            build_router_with_app_state(AppState::unready(auth).with_watch_wake(watch_cfg));
        let res = unready_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/watch/wake")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn send_watch_ack_mints_watch_audience_jwt_and_posts_revision() {
        type AckCapture = std::sync::Arc<
            tokio::sync::Mutex<Option<oneshot::Sender<(Option<String>, Value)>>>,
        >;
        let (tx, rx) = oneshot::channel::<(Option<String>, Value)>();
        let tx: AckCapture = std::sync::Arc::new(tokio::sync::Mutex::new(Some(tx)));

        let app = Router::new()
            .route(
                "/v1/watches/ack",
                post(
                    |State(tx): State<AckCapture>,
                     headers: HeaderMap,
                     axum::Json(body): axum::Json<Value>| async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned);
                        if let Some(sender) = tx.lock().await.take() {
                            let _ = sender.send((auth, body));
                        }
                        (StatusCode::OK, axum::Json(json!({ "ok": true })))
                    },
                ),
            )
            .with_state(tx);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let jwt_secret = "shared-watch-jwt-secret";
        let config = WatchWakeConfig::new(
            "dev-wake-secret".to_owned(),
            Some(format!("http://{addr}")),
            Some(jwt_secret.to_owned()),
            None,
        )
        .unwrap();
        let wake = sample_wake();

        send_watch_ack(&config, &wake).await.unwrap();
        let (auth_header, body) = rx.await.unwrap();
        let token = auth_header
            .as_deref()
            .and_then(|h| h.strip_prefix("Bearer "))
            .expect("Bearer JWT expected");

        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_audience(&[WATCH_TOKEN_AUDIENCE]);
        validation.set_issuer(&[WATCH_TOKEN_ISSUER]);
        let decoded = decode::<Value>(
            token,
            &DecodingKey::from_secret(jwt_secret.as_bytes()).unwrap(),
            &validation,
        )
        .expect("ack JWT must verify");

        assert_eq!(decoded.claims["sub"], json!("prn_alice"));
        assert_eq!(decoded.claims["aud"], json!(WATCH_TOKEN_AUDIENCE));
        assert_eq!(decoded.claims["iss"], json!(WATCH_TOKEN_ISSUER));
        assert_eq!(body["resource_key"], json!("github:org/repo#42"));
        assert_eq!(body["role"], json!("author"));
        assert_eq!(body["revision"], json!(5));
        assert_eq!(body["ownership_version"], json!(3));
    }
}
