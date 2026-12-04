//! Read-only views of a session sandbox's files and Git status.
//!
//! Each request runs `centaur-sandbox-files` in the session's sandbox through
//! the backend's one-shot exec transport. These reads never start, resume, or
//! touch a sandbox: they look up the session, confirm the sandbox is already
//! running, and exec. They append no session events and do not count as
//! activity, so an inspected sandbox still pauses when idle.

use std::{sync::Arc, time::Duration};

use centaur_sandbox_core::{SandboxId, SandboxResult, SandboxStatus};
use centaur_session_core::ThreadKey;
use dashmap::DashMap;
use futures_util::{FutureExt, future::BoxFuture};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tracing::warn;

use crate::{SessionRuntime, SessionRuntimeError};

pub(crate) const SANDBOX_FILES_COMMAND: &str = "/usr/local/bin/centaur-sandbox-files";
pub const SANDBOX_FILES_MAX_PATH_BYTES: usize = 512;
pub const SANDBOX_FILES_DEFAULT_MAX_BYTES: usize = 1024 * 1024;
pub const SANDBOX_FILES_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const SANDBOX_FILES_MAX_ENTRIES: usize = 2000;
pub const SANDBOX_FILES_MAX_GIT_REPOS: usize = 20;
pub const SANDBOX_FILES_MAX_GIT_FILES_PER_REPO: usize = 1000;
const SANDBOX_FILES_ROOTS: [&str; 3] = ["workspace", "branches", "uploads"];
const SANDBOX_FILES_PER_SESSION_LIMIT: usize = 4;
const SANDBOX_FILES_GLOBAL_LIMIT: usize = 32;
const SANDBOX_FILES_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SANDBOX_FILES_GIT_STATUS_TIMEOUT: Duration = Duration::from_secs(20);
/// The `file` header line is small; this bounds it on top of `max_bytes`.
const SANDBOX_FILES_HEADER_MAX_BYTES: usize = 64 * 1024;
/// 2,000 entries with 512-byte paths and names fit with room to spare.
const SANDBOX_FILES_ENTRIES_STDOUT_MAX_BYTES: usize = 4 * 1024 * 1024;
/// The helper caps git-status path bytes at 4 MiB; this leaves room for the
/// JSON framing around them.
const SANDBOX_FILES_GIT_STATUS_STDOUT_MAX_BYTES: usize = 8 * 1024 * 1024;
const SANDBOX_FILES_STDERR_MAX_BYTES: usize = 16 * 1024;
/// The shell convention for "command not found"; images built before the
/// helper existed report it.
const COMMAND_NOT_FOUND_EXIT_CODE: i32 = 127;

pub(crate) type SandboxExecFn = Arc<
    dyn Fn(SandboxId, SandboxExecRequest) -> BoxFuture<'static, SandboxResult<SandboxExecOutput>>
        + Send
        + Sync,
>;

/// One argv-only command to run in a sandbox, with output limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxExecRequest {
    pub command: Vec<String>,
    pub stdout_max_bytes: usize,
    pub stderr_max_bytes: usize,
}

/// What a bounded sandbox exec produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SandboxExecOutput {
    pub exit_code: Option<i32>,
    /// The transport's message for a failure without an exit code.
    pub failure: Option<String>,
    pub stdout: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr: Vec<u8>,
    pub stderr_truncated: bool,
}

pub(crate) fn boxed_sandbox_exec<F, Fut>(exec: F) -> SandboxExecFn
where
    F: Fn(SandboxId, SandboxExecRequest) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = SandboxResult<SandboxExecOutput>> + Send + 'static,
{
    Arc::new(move |id, request| exec(id, request).boxed())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxFilesRequest {
    /// List a directory. An empty path lists the readable roots.
    Entries { path: String },
    /// Read up to `max_bytes` of a regular file.
    File { path: String, max_bytes: usize },
    /// Summarize the workspace and branch clones' Git status.
    GitStatus,
}

impl SandboxFilesRequest {
    fn validate(&self) -> Result<(), SandboxFilesError> {
        match self {
            Self::Entries { path } => validate_sandbox_files_path(path, true),
            Self::File { path, max_bytes } => {
                validate_sandbox_files_path(path, false)?;
                validate_sandbox_files_max_bytes(*max_bytes)
            }
            Self::GitStatus => Ok(()),
        }
    }

    fn exec_request(&self) -> SandboxExecRequest {
        let (argument, stdout_max_bytes) = match self {
            Self::Entries { path } => (
                serde_json::json!({ "op": "entries", "path": path }),
                SANDBOX_FILES_ENTRIES_STDOUT_MAX_BYTES,
            ),
            Self::File { path, max_bytes } => (
                serde_json::json!({ "op": "file", "path": path, "max_bytes": max_bytes }),
                SANDBOX_FILES_HEADER_MAX_BYTES + max_bytes,
            ),
            Self::GitStatus => (
                serde_json::json!({ "op": "git-status" }),
                SANDBOX_FILES_GIT_STATUS_STDOUT_MAX_BYTES,
            ),
        };
        SandboxExecRequest {
            command: vec![SANDBOX_FILES_COMMAND.to_owned(), argument.to_string()],
            stdout_max_bytes,
            stderr_max_bytes: SANDBOX_FILES_STDERR_MAX_BYTES,
        }
    }

    fn timeout(&self) -> Duration {
        match self {
            Self::Entries { .. } | Self::File { .. } => SANDBOX_FILES_READ_TIMEOUT,
            Self::GitStatus => SANDBOX_FILES_GIT_STATUS_TIMEOUT,
        }
    }

    fn parse(&self, stdout: &[u8]) -> Result<SandboxFilesBody, SandboxFilesError> {
        match self {
            Self::Entries { .. } => parse_entries(stdout).map(SandboxFilesBody::Entries),
            Self::File { max_bytes, .. } => {
                parse_file(stdout, *max_bytes).map(SandboxFilesBody::File)
            }
            Self::GitStatus => parse_git_status(stdout).map(SandboxFilesBody::GitStatus),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxFilesOutput {
    pub sandbox_id: String,
    pub body: SandboxFilesBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SandboxFilesBody {
    Entries(SandboxEntries),
    File(SandboxFileContents),
    GitStatus(SandboxGitStatus),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxEntries {
    pub path: String,
    pub entries: Vec<SandboxEntry>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxEntry {
    pub name: String,
    /// The path to pass back to `entries` or `file`.
    pub path: String,
    pub kind: SandboxEntryKind,
    /// Whether the entry is a symlink; `kind` describes its contained target.
    #[serde(default)]
    pub symlink: bool,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub mtime_ms: Option<i64>,
    /// Whether Git ignores the entry.
    #[serde(default)]
    pub ignored: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEntryKind {
    Directory,
    File,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SandboxFileContents {
    pub path: String,
    /// The file's size when it was opened, which may exceed `max_bytes`.
    pub size: u64,
    pub mtime_ms: Option<i64>,
    pub max_bytes: usize,
    /// Whether the file is longer than `max_bytes`.
    pub truncated: bool,
    /// Whether the read bytes contain NUL or are not UTF-8. Binary files
    /// have no `content`.
    pub binary: bool,
    /// The read bytes as UTF-8. When truncated inside a multi-byte
    /// character, the incomplete trailing bytes are dropped.
    pub content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SandboxFileHeader {
    path: String,
    size: u64,
    #[serde(default)]
    mtime_ms: Option<i64>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxGitStatus {
    pub repos: Vec<SandboxGitRepo>,
    /// Whether more repositories exist than were reported.
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxGitRepo {
    /// `workspace` or `branches/<org>/<repo>`.
    pub path: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub head: Option<String>,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub ahead: Option<u64>,
    #[serde(default)]
    pub behind: Option<u64>,
    #[serde(default)]
    pub files: Vec<SandboxGitFile>,
    /// Whether more changed files exist than were reported.
    #[serde(default)]
    pub truncated: bool,
    /// Why this repository's status could not be read.
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxGitFile {
    pub path: String,
    #[serde(default)]
    pub orig_path: Option<String>,
    /// Porcelain v2 index status (`.` for unchanged, `?` for untracked).
    pub index: String,
    /// Porcelain v2 worktree status.
    pub worktree: String,
    #[serde(default)]
    pub conflicted: bool,
    #[serde(default)]
    pub untracked: bool,
}

/// Why a session sandbox could not be inspected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxFilesState {
    /// No sandbox is assigned, or it was stopped or deleted.
    Absent,
    /// The sandbox is suspended.
    Paused,
    /// The sandbox exists but is not ready yet.
    Starting,
    /// The backend reported a state it could not classify, or could not be
    /// reached.
    Unavailable,
}

#[derive(Debug, Error)]
pub enum SandboxFilesError {
    #[error("{0}")]
    InvalidPath(String),
    #[error("{0}")]
    InvalidMaxBytes(String),
    #[error("the session sandbox is not running")]
    NotRunning {
        state: SandboxFilesState,
        sandbox_id: Option<String>,
    },
    #[error("too many sandbox file requests are in flight; retry shortly")]
    Busy,
    #[error("sandbox file request timed out after {seconds} seconds")]
    Timeout { seconds: u64 },
    #[error("sandbox file inspection is not supported by this sandbox")]
    Unsupported,
    /// The helper refused the request, for example a missing path.
    #[error("{message}")]
    Rejected { code: String, message: String },
    /// The exec or its output failed in a way that is not the caller's fault.
    #[error("sandbox file inspection failed: {0}")]
    Failed(String),
    #[error(transparent)]
    Runtime(#[from] SessionRuntimeError),
}

impl SandboxFilesError {
    /// A stable machine-readable code for the API response.
    pub fn code(&self) -> &str {
        match self {
            Self::InvalidPath(_) => "invalid_path",
            Self::InvalidMaxBytes(_) => "invalid_max_bytes",
            Self::NotRunning { .. } => "sandbox_not_running",
            Self::Busy => "sandbox_files_busy",
            Self::Timeout { .. } => "sandbox_files_timeout",
            Self::Unsupported => "sandbox_files_unsupported",
            Self::Rejected { code, .. } => code,
            Self::Failed(_) => "sandbox_files_failed",
            Self::Runtime(_) => "internal",
        }
    }
}

/// Validate a request path the same way the in-sandbox helper does: at most
/// 512 UTF-8 bytes, relative, no NUL or backslash, no empty, `.`, `..`, or
/// `.git` segments, and a first segment of `workspace`, `branches`, or
/// `uploads`. The empty path, the root listing, is allowed only when
/// `allow_root` is set.
pub fn validate_sandbox_files_path(path: &str, allow_root: bool) -> Result<(), SandboxFilesError> {
    let invalid = |message: &str| Err(SandboxFilesError::InvalidPath(message.to_owned()));
    if path.is_empty() {
        return if allow_root {
            Ok(())
        } else {
            invalid("path is required")
        };
    }
    if path.len() > SANDBOX_FILES_MAX_PATH_BYTES {
        return Err(SandboxFilesError::InvalidPath(format!(
            "path exceeds {SANDBOX_FILES_MAX_PATH_BYTES} bytes"
        )));
    }
    if path.contains(['\0', '\\']) {
        return invalid("path contains a forbidden character");
    }
    if path.starts_with('/') {
        return invalid("path must be relative to the agent home");
    }
    for segment in path.split('/') {
        if matches!(segment, "" | "." | "..") {
            return invalid("path contains an empty, '.', or '..' segment");
        }
        if segment == ".git" {
            return invalid("path must not enter a .git directory");
        }
    }
    if !path
        .split('/')
        .next()
        .is_some_and(|root| SANDBOX_FILES_ROOTS.contains(&root))
    {
        return invalid("path must start with workspace, branches, or uploads");
    }
    Ok(())
}

pub fn validate_sandbox_files_max_bytes(max_bytes: usize) -> Result<(), SandboxFilesError> {
    if (1..=SANDBOX_FILES_MAX_BYTES).contains(&max_bytes) {
        Ok(())
    } else {
        Err(SandboxFilesError::InvalidMaxBytes(format!(
            "max_bytes must be between 1 and {SANDBOX_FILES_MAX_BYTES}"
        )))
    }
}

/// Concurrency limits for sandbox file requests, per session and overall.
#[derive(Clone)]
pub(crate) struct SandboxFilesLimiter {
    global: Arc<Semaphore>,
    per_session: Arc<DashMap<String, Arc<Semaphore>>>,
    per_session_limit: usize,
}

impl Default for SandboxFilesLimiter {
    fn default() -> Self {
        Self::new(SANDBOX_FILES_GLOBAL_LIMIT, SANDBOX_FILES_PER_SESSION_LIMIT)
    }
}

impl SandboxFilesLimiter {
    fn new(global_limit: usize, per_session_limit: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(global_limit)),
            per_session: Arc::new(DashMap::new()),
            per_session_limit,
        }
    }

    /// Take a slot without waiting, or fail with `Busy`.
    fn try_acquire(&self, thread_key: &ThreadKey) -> Result<SandboxFilesPermit, SandboxFilesError> {
        // Built first so a failed acquire still forgets the session entry.
        let mut permit = SandboxFilesPermit {
            thread_key: thread_key.as_str().to_owned(),
            per_session: self.per_session.clone(),
            session: None,
            global: None,
        };
        let session = self
            .per_session
            .entry(thread_key.as_str().to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_session_limit)))
            .clone();
        // `try_acquire_owned` consumes this reference, also on failure.
        permit.session = Some(
            session
                .try_acquire_owned()
                .map_err(|_| SandboxFilesError::Busy)?,
        );
        permit.global = Some(
            self.global
                .clone()
                .try_acquire_owned()
                .map_err(|_| SandboxFilesError::Busy)?,
        );
        Ok(permit)
    }
}

/// Held for the duration of one request. Dropping it releases both slots and
/// forgets an idle session's semaphore.
pub(crate) struct SandboxFilesPermit {
    thread_key: String,
    per_session: Arc<DashMap<String, Arc<Semaphore>>>,
    session: Option<OwnedSemaphorePermit>,
    global: Option<OwnedSemaphorePermit>,
}

impl Drop for SandboxFilesPermit {
    fn drop(&mut self) {
        self.global.take();
        self.session.take();
        // The map's own reference is the only one left once no request for
        // this session holds a permit.
        self.per_session
            .remove_if(&self.thread_key, |_, semaphore| {
                Arc::strong_count(semaphore) == 1
            });
    }
}

impl SessionRuntime {
    /// Inspect a session sandbox's files or Git status without changing it.
    ///
    /// Only the session row, the sandbox's status, and the exec transport are
    /// consulted. A sandbox that is not running is reported as
    /// [`SandboxFilesError::NotRunning`]; it is never started or resumed.
    pub async fn inspect_sandbox_files(
        &self,
        thread_key: &ThreadKey,
        request: SandboxFilesRequest,
    ) -> Result<SandboxFilesOutput, SandboxFilesError> {
        request.validate()?;
        let exec = self
            .sandbox_runtime
            .sandbox_exec
            .clone()
            .ok_or(SandboxFilesError::Unsupported)?;
        let _permit = self.sandbox_files_limiter.try_acquire(thread_key)?;
        let session = self
            .store
            .get_session(thread_key)
            .await
            .map_err(SessionRuntimeError::from)?;
        let Some(sandbox_id) = session.sandbox_id else {
            return Err(SandboxFilesError::NotRunning {
                state: SandboxFilesState::Absent,
                sandbox_id: None,
            });
        };
        let id = SandboxId::new(&sandbox_id);
        self.require_running_sandbox_for_files(&id).await?;

        let limit = request.timeout();
        let output = match timeout(limit, exec(id.clone(), request.exec_request())).await {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => {
                self.require_running_sandbox_for_files(&id).await?;
                return Err(SandboxFilesError::Failed(error.to_string()));
            }
            Err(_) => {
                self.require_running_sandbox_for_files(&id).await?;
                return Err(SandboxFilesError::Timeout {
                    seconds: limit.as_secs(),
                });
            }
        };
        match output.exit_code {
            Some(0) => {}
            Some(COMMAND_NOT_FOUND_EXIT_CODE) => return Err(SandboxFilesError::Unsupported),
            exit_code => {
                if exit_code == Some(1)
                    && let Some(rejection) = parse_helper_rejection(&output.stdout)
                {
                    return Err(rejection);
                }
                // A pause or restart kills the exec; report that rather than
                // a generic failure.
                self.require_running_sandbox_for_files(&id).await?;
                return Err(SandboxFilesError::Failed(exec_failure_message(
                    exit_code, &output,
                )));
            }
        }
        if output.stdout_truncated {
            return Err(SandboxFilesError::Failed(
                "helper output exceeded its limit".to_owned(),
            ));
        }
        let body = request.parse(&output.stdout)?;
        Ok(SandboxFilesOutput { sandbox_id, body })
    }

    async fn require_running_sandbox_for_files(
        &self,
        id: &SandboxId,
    ) -> Result<(), SandboxFilesError> {
        let status = match self.sandbox_runtime.manager.status(id).await {
            Ok(status) => status,
            Err(centaur_sandbox_core::SandboxError::NotFound(_)) => SandboxStatus::Gone,
            Err(error) => {
                warn!(
                    sandbox_id = id.as_str(),
                    %error,
                    "failed to read sandbox status for a file request"
                );
                SandboxStatus::Unknown("status unavailable".to_owned())
            }
        };
        match sandbox_files_state(&status) {
            None => Ok(()),
            Some(state) => Err(SandboxFilesError::NotRunning {
                state,
                sandbox_id: Some(id.as_str().to_owned()),
            }),
        }
    }
}

fn sandbox_files_state(status: &SandboxStatus) -> Option<SandboxFilesState> {
    match status {
        SandboxStatus::Running => None,
        SandboxStatus::Created => Some(SandboxFilesState::Starting),
        SandboxStatus::Suspended => Some(SandboxFilesState::Paused),
        SandboxStatus::Stopped | SandboxStatus::Gone => Some(SandboxFilesState::Absent),
        SandboxStatus::Unknown(_) => Some(SandboxFilesState::Unavailable),
    }
}

fn exec_failure_message(exit_code: Option<i32>, output: &SandboxExecOutput) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    let mut message = match (exit_code, output.failure.as_deref()) {
        (Some(code), _) => format!("helper exited with status {code}"),
        (None, Some(failure)) => format!("exec failed: {failure}"),
        (None, None) => "exec failed".to_owned(),
    };
    if !stderr.is_empty() {
        message.push_str(": ");
        message.push_str(stderr);
    }
    message
}

#[derive(Deserialize)]
struct HelperRejection {
    ok: bool,
    code: String,
    error: String,
}

/// The helper's `{"ok": false, "code", "error"}` refusal, if that is what
/// `stdout` holds.
fn parse_helper_rejection(stdout: &[u8]) -> Option<SandboxFilesError> {
    let rejection = serde_json::from_slice::<HelperRejection>(stdout).ok()?;
    if rejection.ok || rejection.code.is_empty() {
        return None;
    }
    Some(match rejection.code.as_str() {
        "invalid_path" => SandboxFilesError::InvalidPath(rejection.error),
        "invalid_max_bytes" => SandboxFilesError::InvalidMaxBytes(rejection.error),
        _ => SandboxFilesError::Rejected {
            code: rejection.code,
            message: rejection.error,
        },
    })
}

fn malformed(what: &str, error: impl std::fmt::Display) -> SandboxFilesError {
    SandboxFilesError::Failed(format!("helper returned malformed {what}: {error}"))
}

fn parse_entries(stdout: &[u8]) -> Result<SandboxEntries, SandboxFilesError> {
    let mut entries: SandboxEntries =
        serde_json::from_slice(stdout).map_err(|error| malformed("entries", error))?;
    if entries.entries.len() > SANDBOX_FILES_MAX_ENTRIES {
        entries.entries.truncate(SANDBOX_FILES_MAX_ENTRIES);
        entries.truncated = true;
    }
    Ok(entries)
}

fn parse_file(stdout: &[u8], max_bytes: usize) -> Result<SandboxFileContents, SandboxFilesError> {
    let Some(newline) = stdout.iter().position(|byte| *byte == b'\n') else {
        return Err(malformed("file", "missing header"));
    };
    let header: SandboxFileHeader =
        serde_json::from_slice(&stdout[..newline]).map_err(|error| malformed("file", error))?;
    let mut contents = &stdout[newline + 1..];
    let mut truncated = header.truncated;
    if contents.len() > max_bytes {
        contents = &contents[..max_bytes];
        truncated = true;
    }
    let content = decode_text(contents, truncated);
    Ok(SandboxFileContents {
        path: header.path,
        size: header.size,
        mtime_ms: header.mtime_ms,
        max_bytes,
        truncated,
        binary: content.is_none(),
        content,
    })
}

/// Decode `bytes` as text, or `None` when they look binary: they contain NUL
/// or are not UTF-8. A read cut short by `max_bytes` can end inside a
/// multi-byte character; those trailing bytes are dropped rather than
/// treating the file as binary.
pub(crate) fn decode_text(bytes: &[u8], truncated: bool) -> Option<String> {
    if bytes.contains(&0) {
        return None;
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text.to_owned()),
        Err(error) if truncated && error.error_len().is_none() => {
            std::str::from_utf8(&bytes[..error.valid_up_to()])
                .ok()
                .map(str::to_owned)
        }
        Err(_) => None,
    }
}

fn parse_git_status(stdout: &[u8]) -> Result<SandboxGitStatus, SandboxFilesError> {
    let mut status: SandboxGitStatus =
        serde_json::from_slice(stdout).map_err(|error| malformed("git status", error))?;
    if status.repos.len() > SANDBOX_FILES_MAX_GIT_REPOS {
        status.repos.truncate(SANDBOX_FILES_MAX_GIT_REPOS);
        status.truncated = true;
    }
    for repo in &mut status.repos {
        if repo.files.len() > SANDBOX_FILES_MAX_GIT_FILES_PER_REPO {
            repo.files.truncate(SANDBOX_FILES_MAX_GIT_FILES_PER_REPO);
            repo.truncated = true;
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_the_helper_rules() {
        for path in [
            "workspace",
            "branches/acme/repo",
            "uploads/report.pdf",
            "workspace/-n",
            "workspace/.github/ci.yml",
        ] {
            assert!(validate_sandbox_files_path(path, false).is_ok(), "{path}");
        }
        assert!(validate_sandbox_files_path("", true).is_ok());
        let long = format!("workspace/{}", "é".repeat(251));
        assert_eq!(long.len(), 512);
        assert!(validate_sandbox_files_path(&long, false).is_ok());
        for path in [
            "",
            "/workspace",
            "workspace/",
            "workspace//a",
            "workspace/./a",
            "workspace/../.ssh",
            "workspace/.git",
            "workspace/repo/.git/config",
            "workspace\\a",
            "workspace/a\0b",
            "tmp/a",
            ".ssh/id_rsa",
            &format!("{long}é"),
        ] {
            assert!(
                matches!(
                    validate_sandbox_files_path(path, false),
                    Err(SandboxFilesError::InvalidPath(_))
                ),
                "{path:?}"
            );
        }
    }

    #[test]
    fn max_bytes_must_be_within_bounds() {
        assert!(validate_sandbox_files_max_bytes(1).is_ok());
        assert!(validate_sandbox_files_max_bytes(SANDBOX_FILES_MAX_BYTES).is_ok());
        for value in [0, SANDBOX_FILES_MAX_BYTES + 1] {
            let error = validate_sandbox_files_max_bytes(value).unwrap_err();
            assert_eq!(error.code(), "invalid_max_bytes");
        }
    }

    #[test]
    fn exec_requests_are_argv_only_and_bounded() {
        let request = SandboxFilesRequest::File {
            path: "workspace/a b; rm -rf /".to_owned(),
            max_bytes: 10,
        };
        let exec = request.exec_request();
        assert_eq!(exec.command.len(), 2);
        assert_eq!(exec.command[0], SANDBOX_FILES_COMMAND);
        let argument: serde_json::Value = serde_json::from_str(&exec.command[1]).unwrap();
        assert_eq!(
            argument,
            serde_json::json!({ "op": "file", "path": "workspace/a b; rm -rf /", "max_bytes": 10 })
        );
        assert_eq!(exec.stdout_max_bytes, SANDBOX_FILES_HEADER_MAX_BYTES + 10);
        assert_eq!(request.timeout(), Duration::from_secs(10));
        assert_eq!(
            SandboxFilesRequest::GitStatus.timeout(),
            Duration::from_secs(20)
        );
    }

    #[test]
    fn text_detection_handles_binary_and_split_characters() {
        assert_eq!(decode_text(b"hello", false).as_deref(), Some("hello"));
        assert_eq!(decode_text(b"a\0b", false), None);
        assert_eq!(decode_text(&[0xff, 0x61], false), None);
        let euro = "a€".as_bytes();
        // Cut inside the three-byte euro sign.
        assert_eq!(decode_text(&euro[..2], true).as_deref(), Some("a"));
        assert_eq!(decode_text(&euro[..3], true).as_deref(), Some("a"));
        // A file that really ends mid-character is not text.
        assert_eq!(decode_text(&euro[..2], false), None);
        // Invalid bytes before the cut are still binary.
        assert_eq!(decode_text(&[0xff, 0xe2, 0x82], true), None);
    }

    #[test]
    fn file_output_is_split_into_header_and_contents() {
        let mut stdout =
            br#"{"ok":true,"path":"workspace/a.txt","size":9,"mtime_ms":5,"truncated":true}"#
                .to_vec();
        stdout.push(b'\n');
        stdout.extend_from_slice("ab€".as_bytes());
        let file = parse_file(&stdout[..stdout.len() - 1], 4).unwrap();
        assert_eq!(file.path, "workspace/a.txt");
        assert_eq!(file.size, 9);
        assert!(file.truncated);
        assert!(!file.binary);
        assert_eq!(file.content.as_deref(), Some("ab"));

        let file = parse_file(&stdout, 2).unwrap();
        assert!(file.truncated);
        assert_eq!(file.content.as_deref(), Some("ab"));

        assert!(matches!(
            parse_file(b"no header", 10),
            Err(SandboxFilesError::Failed(_))
        ));
    }

    #[test]
    fn helper_rejections_keep_their_codes() {
        let rejection = parse_helper_rejection(
            br#"{"ok":false,"code":"outside_root","error":"path resolves outside the readable roots"}"#,
        )
        .unwrap();
        assert_eq!(rejection.code(), "outside_root");
        assert!(matches!(
            parse_helper_rejection(br#"{"ok":false,"code":"invalid_path","error":"bad"}"#),
            Some(SandboxFilesError::InvalidPath(_))
        ));
        assert!(parse_helper_rejection(b"Traceback").is_none());
        assert!(parse_helper_rejection(br#"{"ok":true,"code":"x","error":"y"}"#).is_none());
    }

    #[test]
    fn listings_and_git_status_are_capped() {
        let entries = (0..SANDBOX_FILES_MAX_ENTRIES + 1)
            .map(|index| {
                serde_json::json!({
                    "name": format!("f{index}"),
                    "path": format!("workspace/f{index}"),
                    "kind": "file",
                })
            })
            .collect::<Vec<_>>();
        let stdout = serde_json::to_vec(&serde_json::json!({
            "ok": true, "path": "workspace", "entries": entries, "truncated": false,
        }))
        .unwrap();
        let listing = parse_entries(&stdout).unwrap();
        assert_eq!(listing.entries.len(), SANDBOX_FILES_MAX_ENTRIES);
        assert!(listing.truncated);

        let files = (0..SANDBOX_FILES_MAX_GIT_FILES_PER_REPO + 1)
            .map(|index| serde_json::json!({ "path": format!("f{index}"), "index": "?", "worktree": "?" }))
            .collect::<Vec<_>>();
        let repos = (0..SANDBOX_FILES_MAX_GIT_REPOS + 1)
            .map(|index| serde_json::json!({ "path": format!("branches/acme/r{index}"), "files": files }))
            .collect::<Vec<_>>();
        let stdout = serde_json::to_vec(&serde_json::json!({
            "ok": true, "repos": repos, "truncated": false,
        }))
        .unwrap();
        let status = parse_git_status(&stdout).unwrap();
        assert_eq!(status.repos.len(), SANDBOX_FILES_MAX_GIT_REPOS);
        assert!(status.truncated);
        assert!(
            status
                .repos
                .iter()
                .all(|repo| repo.truncated
                    && repo.files.len() == SANDBOX_FILES_MAX_GIT_FILES_PER_REPO)
        );
    }

    #[test]
    fn sandbox_states_map_to_stable_names() {
        assert_eq!(sandbox_files_state(&SandboxStatus::Running), None);
        assert_eq!(
            sandbox_files_state(&SandboxStatus::Created),
            Some(SandboxFilesState::Starting)
        );
        assert_eq!(
            sandbox_files_state(&SandboxStatus::Suspended),
            Some(SandboxFilesState::Paused)
        );
        for status in [SandboxStatus::Stopped, SandboxStatus::Gone] {
            assert_eq!(
                sandbox_files_state(&status),
                Some(SandboxFilesState::Absent)
            );
        }
        assert_eq!(
            sandbox_files_state(&SandboxStatus::Unknown("x".to_owned())),
            Some(SandboxFilesState::Unavailable)
        );
        assert_eq!(
            serde_json::to_value(SandboxFilesState::Paused).unwrap(),
            "paused"
        );
    }

    #[test]
    fn limiter_caps_per_session_and_global_requests() {
        let limiter = SandboxFilesLimiter::new(3, 2);
        let a = ThreadKey::try_from("api:client:a".to_owned()).unwrap();
        let b = ThreadKey::try_from("api:client:b".to_owned()).unwrap();
        let first = limiter.try_acquire(&a).unwrap();
        let _second = limiter.try_acquire(&a).unwrap();
        assert!(matches!(
            limiter.try_acquire(&a),
            Err(SandboxFilesError::Busy)
        ));
        let _third = limiter.try_acquire(&b).unwrap();
        assert!(matches!(
            limiter.try_acquire(&b),
            Err(SandboxFilesError::Busy)
        ));
        drop(first);
        let _fourth = limiter.try_acquire(&a).unwrap();
    }

    #[test]
    fn limiter_forgets_idle_sessions() {
        let limiter = SandboxFilesLimiter::new(4, 4);
        let a = ThreadKey::try_from("api:client:a".to_owned()).unwrap();
        let permit = limiter.try_acquire(&a).unwrap();
        assert_eq!(limiter.per_session.len(), 1);
        drop(permit);
        assert!(limiter.per_session.is_empty());
        // A failed acquire does not leak its session entry either.
        let single = SandboxFilesLimiter::new(4, 0);
        assert!(single.try_acquire(&a).is_err());
        assert!(single.per_session.is_empty());
        let busy = SandboxFilesLimiter::new(0, 4);
        assert!(busy.try_acquire(&a).is_err());
        assert!(busy.per_session.is_empty());
    }
}
