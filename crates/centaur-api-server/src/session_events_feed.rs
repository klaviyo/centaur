//! Generic principal-scoped execution lifecycle SSE feed (`GET /api/sessions/events`).
//!
//! Channel-agnostic stream of durable execution lifecycle events
//! (`session.execution_started`, `session.execution_completed`,
//! `session.execution_failed`, `session.execution_cancelled`) across all
//! sessions the authenticated caller is authorized to read, ordered by
//! globally monotonic `session_events.event_id`.
//!
//! Callers pass optional `prefix` and `after_event_id` query parameters to
//! narrow the feed and resume cleanly after disconnects or offline periods.

use std::{convert::Infallible, time::Duration};

use axum::{
    extract::{Query, State},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    Extension,
};
use centaur_session_core::ThreadKey;
use futures_util::{StreamExt, stream};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, PgPool, postgres::PgListener};

use crate::{
    ApiError, AppState,
    auth::{AuthenticatedCaller, CallerClass},
    routes::{SessionTarget, StreamAccess, stream_access_for},
    types::stream_error_sse,
};

const SESSION_EVENTS_CHANNEL: &str = "session_events";
const BATCH_LIMIT: i64 = 100;
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(2);
const LIFECYCLE_EVENT_TYPES: [&str; 4] = [
    "session.execution_started",
    "session.execution_completed",
    "session.execution_failed",
    "session.execution_cancelled",
];

#[derive(Debug, Deserialize)]
pub(crate) struct SessionsEventsQuery {
    #[serde(default)]
    pub(crate) after_event_id: Option<i64>,
    #[serde(default)]
    pub(crate) prefix: Option<String>,
}

#[derive(Debug, FromRow)]
struct LifecycleEventRow {
    event_id: i64,
    thread_key: String,
    execution_id: Option<String>,
    event_type: String,
    payload: Value,
    execution_metadata: Option<Value>,
}

/// Resolves the SQL prefix filter and principal filter enforced for `caller`.
fn resolve_feed_scope(
    caller: &AuthenticatedCaller,
    requested_prefix: Option<&str>,
) -> Result<(Option<String>, Option<String>), ApiError> {
    let requested = requested_prefix
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let principal = caller.principal_subject().map(ToOwned::to_owned);

    match caller.class() {
        CallerClass::User => {
            let Some(oauth) = caller.session_oauth() else {
                return Err(ApiError::Forbidden(
                    "caller is not authorized for session events".to_owned(),
                ));
            };
            let required_prefix = format!("user:{}:", oauth.principal_oid);
            let effective = match requested {
                Some(prefix) if prefix.starts_with(&required_prefix) => prefix.to_owned(),
                Some(_) => {
                    return Err(ApiError::Forbidden(
                        "requested prefix is outside the caller's session namespace".to_owned(),
                    ));
                }
                None => required_prefix,
            };
            Ok((Some(effective), principal))
        }
        CallerClass::ApiClient => {
            let required_prefix = format!("api:{}:", caller.identity());
            let effective = match requested {
                Some(prefix) if prefix.starts_with(&required_prefix) => prefix.to_owned(),
                Some(_) => {
                    return Err(ApiError::Forbidden(
                        "requested prefix is outside the API client's session namespace".to_owned(),
                    ));
                }
                None => required_prefix,
            };
            Ok((Some(effective), principal))
        }
        _ => Ok((requested.map(ToOwned::to_owned), principal)),
    }
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut escaped = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('%');
    escaped
}

fn format_lifecycle_event(row: LifecycleEventRow) -> Result<Event, serde_json::Error> {
    let mut payload = match row.payload {
        Value::Object(map) => map,
        other => {
            let mut map = serde_json::Map::new();
            map.insert("payload".to_owned(), other);
            map
        }
    };
    payload
        .entry("thread_key".to_owned())
        .or_insert_with(|| json!(row.thread_key));
    if let Some(execution_id) = row.execution_id {
        payload
            .entry("execution_id".to_owned())
            .or_insert_with(|| json!(execution_id));
    }
    if row.event_type == "session.execution_started"
        && let Some(metadata) = row.execution_metadata
        && !metadata.is_null()
        && !payload.contains_key("metadata")
    {
        payload.insert("metadata".to_owned(), metadata);
    }
    let data = serde_json::to_string(&Value::Object(payload))?;
    Ok(Event::default()
        .id(row.event_id.to_string())
        .event(row.event_type)
        .data(data))
}

async fn fetch_lifecycle_events(
    pool: &PgPool,
    after_event_id: i64,
    like_pattern: Option<&str>,
    principal: Option<&str>,
) -> Result<Vec<LifecycleEventRow>, sqlx::Error> {
    sqlx::query_as::<_, LifecycleEventRow>(
        r#"
        select
            e.event_id,
            e.thread_key,
            e.execution_id,
            e.event_type,
            e.payload,
            ex.metadata as execution_metadata
        from session_events e
        join sessions s on s.thread_key = e.thread_key
        left join session_executions ex on ex.execution_id = e.execution_id
        where e.event_id > $1
          and e.event_type = any($2)
          and ($3::text is null or e.thread_key like $3 escape '\')
          and ($4::text is null or s.iron_control_principal = $4)
        order by e.event_id asc
        limit $5
        "#,
    )
    .bind(after_event_id)
    .bind(&LIFECYCLE_EVENT_TYPES[..])
    .bind(like_pattern)
    .bind(principal)
    .bind(BATCH_LIMIT)
    .fetch_all(pool)
    .await
}

pub(crate) async fn stream_sessions_events(
    State(state): State<AppState>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Query(query): Query<SessionsEventsQuery>,
) -> Result<Response, ApiError> {
    let _runtime = state.runtime()?;
    let pool = state.pool()?;
    let (prefix, principal) = resolve_feed_scope(&caller, query.prefix.as_deref())?;
    let like_pattern = prefix.as_deref().map(escape_like_prefix);
    let after_event_id = query.after_event_id.unwrap_or(0).max(0);
    let access = stream_access_for(&state, &caller)?;

    let mut listener = PgListener::connect_with(&pool)
        .await
        .map_err(|error| ApiError::Internal(format!("failed to connect event listener: {error}")))?;
    listener
        .listen(SESSION_EVENTS_CHANNEL)
        .await
        .map_err(|error| ApiError::Internal(format!("failed to listen for session events: {error}")))?;

    struct FeedState {
        pool: PgPool,
        listener: PgListener,
        caller: AuthenticatedCaller,
        like_pattern: Option<String>,
        principal: Option<String>,
        cursor: i64,
        pending: std::collections::VecDeque<Event>,
        ended: bool,
    }

    let initial = FeedState {
        pool,
        listener,
        caller,
        like_pattern,
        principal,
        cursor: after_event_id,
        pending: std::collections::VecDeque::new(),
        ended: false,
    };

    let events_stream = stream::unfold(initial, |mut st| async move {
        if st.ended {
            return None;
        }
        loop {
            if let Some(event) = st.pending.pop_front() {
                return Some((Ok::<Event, Infallible>(event), st));
            }

            match fetch_lifecycle_events(
                &st.pool,
                st.cursor,
                st.like_pattern.as_deref(),
                st.principal.as_deref(),
            )
            .await
            {
                Ok(rows) if !rows.is_empty() => {
                    for row in rows {
                        st.cursor = row.event_id;
                        let Ok(thread_key) = ThreadKey::try_from(row.thread_key.clone()) else {
                            continue;
                        };
                        if SessionTarget::from_thread_key(&thread_key)
                            .admit_read(&st.caller)
                            .is_err()
                        {
                            continue;
                        }
                        match format_lifecycle_event(row) {
                            Ok(event) => st.pending.push_back(event),
                            Err(error) => {
                                tracing::error!(%error, "failed to serialize session lifecycle event");
                            }
                        }
                    }
                    if let Some(event) = st.pending.pop_front() {
                        return Some((Ok::<Event, Infallible>(event), st));
                    }
                    continue;
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::error!(%error, "sessions event feed query failed");
                    st.ended = true;
                    return Some((Ok(stream_error_sse("event stream failed")), st));
                }
            }

            // Wait for Postgres NOTIFY or periodic fallback tick.
            match tokio::time::timeout(FALLBACK_POLL_INTERVAL, st.listener.recv()).await {
                Ok(Ok(_)) | Err(_) => continue,
                Ok(Err(error)) => {
                    tracing::warn!(%error, "sessions event listener disconnected");
                    st.ended = true;
                    return Some((Ok(stream_error_sse("event stream disconnected")), st));
                }
            }
        }
    });

    let events_stream = match access {
        Some(StreamAccess { deadline, recheck }) => {
            crate::stream_access::cut_at(events_stream, deadline, recheck, |reason| {
                Ok(reason.sse_event())
            })
            .boxed()
        }
        None => events_stream.boxed(),
    };

    Ok(Sse::new(events_stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode, header},
    };
    use tower::ServiceExt;

    use crate::{
        ApiAuthConfig, AppState,
        auth::{AuthenticatedCaller, Capability, CallerClass},
        build_router_with_app_state,
        mcp::SessionOAuth,
    };

    use super::{escape_like_prefix, resolve_feed_scope};

    fn user_caller(principal_oid: &str) -> AuthenticatedCaller {
        AuthenticatedCaller::for_session_oauth(SessionOAuth {
            user_id: 1,
            user_oid: "usr_alice".to_owned(),
            principal_id: 1,
            principal_oid: principal_oid.to_owned(),
            client_id: 1,
            client_oid: "moc_test".to_owned(),
            grant_id: 1,
            grant_oid: "mog_test".to_owned(),
            scopes: vec!["sessions:read".to_owned()],
            expires_at: i64::MAX,
        })
    }

    fn api_client_caller(client_id: &str, principal: Option<&str>) -> AuthenticatedCaller {
        AuthenticatedCaller::new(
            CallerClass::ApiClient,
            client_id,
            [Capability::SessionsRead],
            None,
            principal.map(str::to_owned),
        )
    }

    #[test]
    fn scopes_user_caller_strictly_to_user_namespace() {
        let caller = user_caller("prn_alice");

        let (prefix, principal) = resolve_feed_scope(&caller, None).unwrap();
        assert_eq!(prefix.as_deref(), Some("user:prn_alice:"));
        assert_eq!(principal.as_deref(), Some("prn_alice"));

        let (narrowed, _) = resolve_feed_scope(&caller, Some("user:prn_alice:web:")).unwrap();
        assert_eq!(narrowed.as_deref(), Some("user:prn_alice:web:"));

        assert!(matches!(
            resolve_feed_scope(&caller, Some("user:prn_bob:")),
            Err(crate::ApiError::Forbidden(_))
        ));
        assert!(matches!(
            resolve_feed_scope(&caller, Some("slack:")),
            Err(crate::ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn scopes_api_client_strictly_to_client_namespace() {
        let caller = api_client_caller("acl_demo", Some("prn_alice"));

        let (prefix, principal) = resolve_feed_scope(&caller, None).unwrap();
        assert_eq!(prefix.as_deref(), Some("api:acl_demo:"));
        assert_eq!(principal.as_deref(), Some("prn_alice"));

        let (narrowed, _) = resolve_feed_scope(&caller, Some("api:acl_demo:sub:")).unwrap();
        assert_eq!(narrowed.as_deref(), Some("api:acl_demo:sub:"));

        assert!(matches!(
            resolve_feed_scope(&caller, Some("api:acl_other:")),
            Err(crate::ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn escapes_sql_like_wildcards_in_prefix() {
        assert_eq!(escape_like_prefix("user:prn_1%a\\b:"), "user:prn\\_1\\%a\\\\b:%");
    }

    #[tokio::test]
    async fn sessions_events_route_requires_auth_and_returns_503_before_ready() {
        let auth = ApiAuthConfig::testing("test-jwt-secret").with_test_admin("test-operator-key");
        let app = build_router_with_app_state(AppState::unready(auth));

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/sessions/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let authed = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/sessions/events?after_event_id=0")
                    .header(header::AUTHORIZATION, "Bearer test-operator-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
