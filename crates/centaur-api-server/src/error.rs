use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use centaur_session_core::ThreadKeyError;
use centaur_session_runtime::{SandboxFilesError, SessionRuntimeError};
use centaur_session_sqlx::SessionStoreError;
use centaur_workflows::WorkflowRuntimeError;
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    BotAccessDenied(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    MethodNotAllowed(String),
    #[error("{0}")]
    PayloadTooLarge(String),
    #[error("{0}")]
    Unprocessable(String),
    #[error("{0}")]
    ServiceUnavailable(String),
    /// Server-side misconfiguration or invariant failure. The message is
    /// logged but never returned to the client.
    #[error("{0}")]
    Internal(String),
    #[error(transparent)]
    Runtime(#[from] SessionRuntimeError),
    /// A read-only sandbox files request failed. Rendered with a stable
    /// `code` and, for a sandbox that is not running, its state.
    #[error(transparent)]
    SandboxFiles(SandboxFilesError),
    #[error(transparent)]
    Workflow(#[from] WorkflowRuntimeError),
    #[error(transparent)]
    Serialize(#[from] serde_json::Error),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}

impl From<centaur_hands::HandsError> for ApiError {
    fn from(error: centaur_hands::HandsError) -> Self {
        match error {
            centaur_hands::HandsError::Store(error) => Self::Sqlx(error),
            centaur_hands::HandsError::NotFound => Self::NotFound("no such hand lease".to_owned()),
            centaur_hands::HandsError::Capacity => {
                Self::ServiceUnavailable("all hands are in use".to_owned())
            }
            centaur_hands::HandsError::NotReady(message) => Self::ServiceUnavailable(message),
            centaur_hands::HandsError::Backend(message) => Self::Internal(message),
            centaur_hands::HandsError::ThreadBusy => Self::ServiceUnavailable(
                "another checkout is claiming this thread's hand".to_owned(),
            ),
        }
    }
}

impl From<SandboxFilesError> for ApiError {
    fn from(error: SandboxFilesError) -> Self {
        match error {
            SandboxFilesError::Runtime(error) => Self::Runtime(error),
            error => Self::SandboxFiles(error),
        }
    }
}

/// The status and public message for a sandbox files failure. Server-side
/// failures get a fixed message; their details are logged.
fn sandbox_files_status(error: &SandboxFilesError) -> (StatusCode, String) {
    let status = match error {
        SandboxFilesError::InvalidPath(_) | SandboxFilesError::InvalidMaxBytes(_) => {
            StatusCode::BAD_REQUEST
        }
        SandboxFilesError::NotRunning { .. } => StatusCode::CONFLICT,
        SandboxFilesError::Busy => StatusCode::TOO_MANY_REQUESTS,
        SandboxFilesError::Timeout { .. } => StatusCode::GATEWAY_TIMEOUT,
        SandboxFilesError::Unsupported => StatusCode::SERVICE_UNAVAILABLE,
        SandboxFilesError::Rejected { code, .. } => match code.as_str() {
            "not_found" => StatusCode::NOT_FOUND,
            "outside_root" | "not_a_directory" | "not_a_file" | "permission_denied" => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            "invalid_request" => StatusCode::BAD_REQUEST,
            _ => StatusCode::BAD_GATEWAY,
        },
        SandboxFilesError::Failed(_) => StatusCode::BAD_GATEWAY,
        SandboxFilesError::Runtime(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = match error {
        SandboxFilesError::Failed(_) | SandboxFilesError::Runtime(_) => {
            tracing::error!(
                status = status.as_u16(),
                error = %error_chain(error),
                "sandbox files request failed"
            );
            "sandbox file inspection failed".to_owned()
        }
        SandboxFilesError::Rejected { .. } if status == StatusCode::BAD_GATEWAY => {
            tracing::error!(error = %error, code = error.code(), "unexpected sandbox files rejection");
            "sandbox file inspection failed".to_owned()
        }
        error => error.to_string(),
    };
    (status, message)
}

fn sandbox_files_response(error: &SandboxFilesError) -> Response {
    let (status, message) = sandbox_files_status(error);
    let code = match error {
        SandboxFilesError::Rejected { .. } if status == StatusCode::BAD_GATEWAY => {
            "sandbox_files_failed"
        }
        error => error.code(),
    };
    let mut body = json!({
        "ok": false,
        "code": code,
        "error": message,
    });
    if let SandboxFilesError::NotRunning { state, sandbox_id } = error {
        body["sandbox"] = json!({ "state": state, "sandbox_id": sandbox_id });
    }
    (status, Json(body)).into_response()
}

impl From<ThreadKeyError> for ApiError {
    fn from(error: ThreadKeyError) -> Self {
        Self::BadRequest(error.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::SandboxFiles(error) = &self {
            return sandbox_files_response(error);
        }
        let status = match &self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::BotAccessDenied(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed(_) => StatusCode::METHOD_NOT_ALLOWED,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unprocessable(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Runtime(SessionRuntimeError::BadRequest(_)) => StatusCode::BAD_REQUEST,
            Self::Runtime(SessionRuntimeError::ShuttingDown) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Runtime(SessionRuntimeError::Brain(_)) => StatusCode::BAD_GATEWAY,
            Self::Runtime(SessionRuntimeError::Store(SessionStoreError::NotFound { .. })) => {
                StatusCode::NOT_FOUND
            }
            Self::Runtime(SessionRuntimeError::Store(SessionStoreError::HarnessConflict {
                ..
            })) => StatusCode::CONFLICT,
            Self::Runtime(SessionRuntimeError::Store(SessionStoreError::PrincipalConflict {
                ..
            })) => StatusCode::CONFLICT,
            Self::Runtime(SessionRuntimeError::Store(
                SessionStoreError::ExecutionActive { .. }
                | SessionStoreError::WorkflowOwnedSandbox { .. },
            )) => StatusCode::CONFLICT,
            Self::Runtime(SessionRuntimeError::IronControl(
                centaur_iron_control::IronControlError::PrincipalDerivation(_),
            )) => StatusCode::BAD_REQUEST,
            Self::Runtime(SessionRuntimeError::IronControl(
                centaur_iron_control::IronControlError::SessionPrincipalNotPreapproved { .. }
                | centaur_iron_control::IronControlError::RequesterNotLinked { .. },
            )) => StatusCode::FORBIDDEN,
            Self::Workflow(WorkflowRuntimeError::BadRequest(_)) => StatusCode::BAD_REQUEST,
            Self::Workflow(WorkflowRuntimeError::Disabled(_)) => StatusCode::FORBIDDEN,
            Self::Workflow(WorkflowRuntimeError::NotFound(_)) => StatusCode::NOT_FOUND,
            Self::Workflow(WorkflowRuntimeError::Upstream(_)) => StatusCode::BAD_GATEWAY,
            Self::Internal(_)
            | Self::SandboxFiles(_)
            | Self::Runtime(_)
            | Self::Workflow(_)
            | Self::Serialize(_)
            | Self::Sqlx(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        // 5xx error details are server-side faults: log them for operators but
        // never echo internals (SQL text, hostnames, config refs) to clients.
        let message = if status.is_server_error() {
            tracing::error!(
                status = status.as_u16(),
                error = %error_chain(&self),
                "API request failed"
            );
            "internal server error".to_owned()
        } else {
            self.to_string()
        };
        let mut body = json!({
            "ok": false,
            "error": message,
        });
        // Structured conflict details let clients (e.g. the slackbot) recover by
        // retrying with the session's existing harness instead of parsing the
        // human-readable message.
        if let Self::Runtime(SessionRuntimeError::Store(SessionStoreError::HarnessConflict {
            existing,
            requested,
            ..
        })) = &self
        {
            body["code"] = json!("harness_conflict");
            body["existing_harness"] = json!(existing);
            body["requested_harness"] = json!(requested);
        }
        if let Self::Runtime(SessionRuntimeError::Store(SessionStoreError::PrincipalConflict {
            existing,
            requested,
            ..
        })) = &self
        {
            body["code"] = json!("principal_conflict");
            body["existing_principal"] = json!(existing);
            body["requested_principal"] = json!(requested);
        }
        if matches!(&self, Self::BotAccessDenied(_)) {
            body["code"] = json!("bot_access_denied");
        }
        if let Self::Runtime(SessionRuntimeError::IronControl(
            centaur_iron_control::IronControlError::SessionPrincipalNotPreapproved { .. },
        )) = &self
        {
            body["code"] = json!("session_principal_not_preapproved");
        }
        // Lets the ingress tell the person how to link their account instead of
        // surfacing a generic failure.
        if let Self::Runtime(SessionRuntimeError::IronControl(
            centaur_iron_control::IronControlError::RequesterNotLinked { provider, .. },
        )) = &self
        {
            body["code"] = json!("requester_not_linked");
            body["provider"] = json!(provider);
        }
        let mut response = (status, Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        response
    }
}

/// Render an error and its full `source()` chain as a single string. Causes
/// already rendered into an ancestor's message are skipped.
pub(crate) fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let rendered = cause.to_string();
        if !message.contains(&rendered) {
            message.push_str(": ");
            message.push_str(&rendered);
        }
        source = cause.source();
    }
    message
}

impl From<centaur_console_db::Error> for ApiError {
    fn from(error: centaur_console_db::Error) -> Self {
        Self::Internal(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use centaur_iron_control::{IronControlError, PrincipalDerivationError};

    #[test]
    fn principal_derivation_errors_are_bad_requests() {
        let response = ApiError::Runtime(SessionRuntimeError::IronControl(
            IronControlError::PrincipalDerivation(PrincipalDerivationError::MissingSlackTeamId),
        ))
        .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn unapproved_session_principals_are_forbidden_with_a_stable_code() {
        let response = ApiError::Runtime(SessionRuntimeError::IronControl(
            IronControlError::SessionPrincipalNotPreapproved {
                foreign_id: "slack-channel-t123-c123".to_owned(),
            },
        ))
        .into_response();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("decode response body");
        assert_eq!(body["code"], "session_principal_not_preapproved");
    }

    #[tokio::test]
    async fn unlinked_requesters_are_forbidden_with_a_stable_code() {
        let response = ApiError::Runtime(SessionRuntimeError::IronControl(
            IronControlError::RequesterNotLinked {
                provider: "linear",
                subject: "lin-user-1".to_owned(),
            },
        ))
        .into_response();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("decode response body");
        assert_eq!(body["code"], "requester_not_linked");
        assert_eq!(body["provider"], "linear");
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        serde_json::from_slice(&body).expect("decode response body")
    }

    #[tokio::test]
    async fn sandbox_not_running_reports_the_sandbox_state() {
        let response = ApiError::from(SandboxFilesError::NotRunning {
            state: centaur_session_runtime::SandboxFilesState::Paused,
            sandbox_id: Some("sandbox-1".to_owned()),
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = response_json(response).await;
        assert_eq!(body["ok"], json!(false));
        assert_eq!(body["code"], json!("sandbox_not_running"));
        assert_eq!(
            body["sandbox"],
            json!({ "state": "paused", "sandbox_id": "sandbox-1" })
        );
        assert!(body["error"].is_string());

        let absent = ApiError::from(SandboxFilesError::NotRunning {
            state: centaur_session_runtime::SandboxFilesState::Absent,
            sandbox_id: None,
        })
        .into_response();
        let body = response_json(absent).await;
        assert_eq!(
            body["sandbox"],
            json!({ "state": "absent", "sandbox_id": null })
        );
    }

    #[tokio::test]
    async fn sandbox_files_errors_have_stable_statuses_and_codes() {
        let cases = [
            (
                SandboxFilesError::InvalidPath("bad".to_owned()),
                StatusCode::BAD_REQUEST,
                "invalid_path",
            ),
            (
                SandboxFilesError::InvalidMaxBytes("bad".to_owned()),
                StatusCode::BAD_REQUEST,
                "invalid_max_bytes",
            ),
            (
                SandboxFilesError::Busy,
                StatusCode::TOO_MANY_REQUESTS,
                "sandbox_files_busy",
            ),
            (
                SandboxFilesError::Timeout { seconds: 10 },
                StatusCode::GATEWAY_TIMEOUT,
                "sandbox_files_timeout",
            ),
            (
                SandboxFilesError::Unsupported,
                StatusCode::SERVICE_UNAVAILABLE,
                "sandbox_files_unsupported",
            ),
            (
                SandboxFilesError::Rejected {
                    code: "outside_root".to_owned(),
                    message: "path resolves outside the readable roots".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "outside_root",
            ),
            (
                SandboxFilesError::Rejected {
                    code: "not_found".to_owned(),
                    message: "path does not exist".to_owned(),
                },
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (
                SandboxFilesError::Rejected {
                    code: "surprise".to_owned(),
                    message: "internal detail".to_owned(),
                },
                StatusCode::BAD_GATEWAY,
                "sandbox_files_failed",
            ),
            (
                SandboxFilesError::Failed("pod exec: secret detail".to_owned()),
                StatusCode::BAD_GATEWAY,
                "sandbox_files_failed",
            ),
        ];
        for (error, status, code) in cases {
            let response = ApiError::from(error).into_response();
            assert_eq!(response.status(), status, "{code}");
            let body = response_json(response).await;
            assert_eq!(body["code"], json!(code));
            assert_eq!(body["ok"], json!(false));
            assert!(!body["error"].as_str().unwrap().contains("detail"));
        }
    }

    #[tokio::test]
    async fn sandbox_files_runtime_errors_keep_their_mapping() {
        let response = ApiError::from(SandboxFilesError::Runtime(SessionRuntimeError::Store(
            SessionStoreError::NotFound {
                thread_key: "api:client:missing".to_owned(),
            },
        )))
        .into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn principal_conflicts_include_structured_details() {
        let response = ApiError::Runtime(SessionRuntimeError::Store(
            SessionStoreError::PrincipalConflict {
                thread_key: "workflow:report".to_owned(),
                existing: "prn_finance".to_owned(),
                requested: "prn_support".to_owned(),
            },
        ))
        .into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("decode response body");
        assert_eq!(body["code"], json!("principal_conflict"));
        assert_eq!(body["existing_principal"], json!("prn_finance"));
        assert_eq!(body["requested_principal"], json!("prn_support"));
    }
}
