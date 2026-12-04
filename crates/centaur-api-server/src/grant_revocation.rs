//! Ending the turns a revoked OAuth grant started.
//!
//! A session OAuth user's `/execute` tags its execution with the grant it ran
//! under (`oauth_grant_id`, see [`crate::routes::user_metadata`]). Revoking a
//! grant stops new requests at once, but a turn already queued or running
//! would otherwise keep going until it finishes. Every path that revokes a
//! grant (the RFC 7009 endpoint, Connected apps, the admin grants list, client
//! edit/disable/delete, account disable, and refresh-token replay) calls
//! [`end_grant_executions`] after the revocation commits: each such execution
//! is failed and its sandbox released.
//!
//! This is best effort by design. The revocation is already durable, so a
//! failure here is logged and never turns the revocation into an error.

use std::time::Duration;

use centaur_console_db::model::{ConsoleModel, McpOauthGrant};

use crate::AppState;

/// Only session OAuth users' threads carry grant-tagged executions.
const USER_THREAD_KEY_PREFIX: &str = "user:";
/// The execution metadata key naming the grant a turn ran under.
pub(crate) const OAUTH_GRANT_METADATA_KEY: &str = "oauth_grant_id";
/// The error a revoked turn fails with.
const REVOKED_ERROR: &str = "the OAuth grant this turn ran under was revoked";
/// How long one grant's executions may take to end before the caller moves on.
const END_TIMEOUT: Duration = Duration::from_secs(20);

/// Fails every queued or running execution started under one of `grant_ids`
/// and releases its sandbox. Logs, never fails.
pub(crate) async fn end_grant_executions(state: &AppState, grant_ids: &[i64]) {
    if grant_ids.is_empty() {
        return;
    }
    let runtime = match state.runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::warn!(
                error = %error,
                grants = grant_ids.len(),
                "could not end the executions of revoked OAuth grants: no session runtime"
            );
            return;
        }
    };
    for &grant_id in grant_ids {
        let grant_oid = McpOauthGrant::oid(grant_id);
        let ended = tokio::time::timeout(
            END_TIMEOUT,
            runtime.stop_executions_with_metadata(
                USER_THREAD_KEY_PREFIX,
                OAUTH_GRANT_METADATA_KEY,
                &grant_oid,
                REVOKED_ERROR,
            ),
        )
        .await;
        match ended {
            Ok(Ok(stopped)) if !stopped.is_empty() => tracing::info!(
                grant_id = %grant_oid,
                executions = ?stopped,
                "ended the executions of a revoked OAuth grant"
            ),
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::warn!(
                grant_id = %grant_oid,
                error = %error,
                "failed to end the executions of a revoked OAuth grant"
            ),
            Err(_) => tracing::warn!(
                grant_id = %grant_oid,
                "timed out ending the executions of a revoked OAuth grant"
            ),
        }
    }
}
