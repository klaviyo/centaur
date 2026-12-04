//! Ending a long-lived session event stream exactly when its caller's access
//! ends.
//!
//! Authorization is checked when a stream opens, but an SSE stream outlives
//! that check. A delegated caller (an API client or a session OAuth user) may
//! read events only until its access token expires or its access is revoked,
//! so [`cut_at`] wraps the stream with two guarantees:
//!
//! 1. **The deadline is strict.** A timer fires at the token's expiry and ends
//!    the stream, and independently every item is checked against the
//!    deadline as it is yielded, so no event produced after expiry reaches the
//!    client even if the timer has not been polled yet.
//! 2. **Revocation is noticed.** A periodic recheck (the live grant, client,
//!    and user) runs while the stream is open; the recheck itself races the
//!    deadline, so a slow database cannot hold the stream open past expiry.
//!
//! A cut stream ends with one terminal `session.stream_error` event whose
//! `error` is `token_expired` or `access_revoked`, so the client knows to
//! refresh its token and reconnect from its last event id. A stream that ends
//! on its own gets no terminal event.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::body::Bytes;
use futures_util::{Stream, StreamExt, future::ready, stream};
use tokio::time::{Instant, sleep, sleep_until};

/// When a stream's access ends, and how often to recheck it before then.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AccessDeadline {
    /// The access token's expiry.
    pub(crate) at: Instant,
    /// How often the live authorization is rechecked.
    pub(crate) recheck_every: Duration,
}

impl AccessDeadline {
    /// The deadline for a token that expires at `expires_at` (Unix seconds).
    pub(crate) fn from_unix_expiry(expires_at: i64, recheck_every: Duration) -> Self {
        Self::from_unix_expiry_at(expires_at, time::OffsetDateTime::now_utc(), recheck_every)
    }

    /// The deadline for `expires_at` as seen at wall-clock `now`. The time
    /// left is computed at full precision, so a token due in 0.2s gets 0.2s,
    /// not a whole second rounded from the current second.
    fn from_unix_expiry_at(
        expires_at: i64,
        now: time::OffsetDateTime,
        recheck_every: Duration,
    ) -> Self {
        let remaining = time::OffsetDateTime::from_unix_timestamp(expires_at)
            .ok()
            .and_then(|expires| Duration::try_from(expires - now).ok())
            .unwrap_or(Duration::ZERO);
        Self {
            at: Instant::now() + remaining,
            recheck_every,
        }
    }
}

/// Why a stream was cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CutReason {
    TokenExpired,
    AccessRevoked,
}

impl CutReason {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::TokenExpired => "token_expired",
            Self::AccessRevoked => "access_revoked",
        }
    }

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::TokenExpired => "access token expired; refresh it and reconnect",
            Self::AccessRevoked => "access was revoked",
        }
    }

    /// The terminal event's JSON body.
    pub(crate) fn json(self) -> serde_json::Value {
        serde_json::json!({ "error": self.code(), "message": self.message() })
    }

    /// The terminal event as a native SSE event.
    pub(crate) fn sse_event(self) -> axum::response::sse::Event {
        axum::response::sse::Event::default()
            .event(crate::types::SessionEventName::StreamError.as_str())
            .json_data(self.json())
            .unwrap_or_else(|_| {
                axum::response::sse::Event::default()
                    .event(crate::types::SessionEventName::StreamError.as_str())
                    .data("{}")
            })
    }

    /// The terminal event as raw SSE bytes, for a proxied body. The leading
    /// blank line ends any frame the cut interrupted, so the terminal event is
    /// always parsed as its own frame.
    pub(crate) fn sse_bytes(self) -> Bytes {
        Bytes::from(format!(
            "\n\nevent: {}\ndata: {}\n\n",
            crate::types::SessionEventName::StreamError.as_str(),
            self.json()
        ))
    }
}

/// Resolves when access ends: at the deadline, or when a recheck reports
/// access gone. `recheck` returns `false` once access is gone; a failed lookup
/// should also return `false`, so the stream fails closed.
pub(crate) async fn access_ended<F, Fut>(deadline: AccessDeadline, mut recheck: F) -> CutReason
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let expiry = sleep_until(deadline.at);
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            biased;
            () = &mut expiry => return CutReason::TokenExpired,
            () = sleep(deadline.recheck_every) => {}
        }
        tokio::select! {
            biased;
            () = &mut expiry => return CutReason::TokenExpired,
            allowed = recheck() => {
                if !allowed {
                    return CutReason::AccessRevoked;
                }
            }
        }
    }
}

/// `items`, cut when access ends, followed by `terminal(reason)` when it was
/// cut. See the module docs for the guarantees.
pub(crate) fn cut_at<S, T, F, Fut>(
    items: S,
    deadline: AccessDeadline,
    recheck: F,
    terminal: impl FnOnce(CutReason) -> T + Send + 'static,
) -> impl Stream<Item = T> + Send + 'static
where
    S: Stream<Item = T> + Send + 'static,
    T: Send + 'static,
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    let reason: Arc<Mutex<Option<CutReason>>> = Arc::new(Mutex::new(None));
    let ended = {
        let reason = reason.clone();
        async move {
            let cut = access_ended(deadline, recheck).await;
            reason.lock().expect("cut reason lock").get_or_insert(cut);
        }
    };
    let at = deadline.at;
    let per_item = {
        let reason = reason.clone();
        move |_: &T| {
            let live = Instant::now() < at;
            if !live {
                reason
                    .lock()
                    .expect("cut reason lock")
                    .get_or_insert(CutReason::TokenExpired);
            }
            ready(live)
        }
    };
    items.take_until(ended).take_while(per_item).chain(
        stream::once(async move {
            let cut = *reason.lock().expect("cut reason lock");
            cut.map(terminal)
        })
        .filter_map(ready),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use futures_util::stream::{self, StreamExt};

    use super::*;

    fn deadline_in(seconds: u64, recheck: u64) -> AccessDeadline {
        AccessDeadline {
            at: Instant::now() + Duration::from_secs(seconds),
            recheck_every: Duration::from_secs(recheck),
        }
    }

    /// One item per second, forever.
    fn ticking() -> impl Stream<Item = String> + Send + 'static {
        stream::unfold(0_u64, |n| async move {
            sleep(Duration::from_secs(1)).await;
            Some((format!("event-{n}"), n + 1))
        })
    }

    fn terminal(reason: CutReason) -> String {
        format!("cut:{}", reason.code())
    }

    #[tokio::test(start_paused = true)]
    async fn the_stream_ends_at_the_deadline_with_token_expired() {
        let started = Instant::now();
        let deadline = deadline_in(5, 60);
        let items: Vec<String> = cut_at(ticking(), deadline, || ready(true), terminal)
            .collect()
            .await;
        // Events at t=1..4 are delivered; the one due at t=5 is not.
        assert_eq!(
            items,
            [
                "event-0",
                "event-1",
                "event-2",
                "event-3",
                "cut:token_expired"
            ]
        );
        assert_eq!(Instant::now() - started, Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn an_item_ready_after_the_deadline_is_never_delivered() {
        // The item is already buffered when the stream is first polled after
        // the deadline; the per-item check still drops it.
        let deadline = deadline_in(2, 60);
        let late = stream::once(async {
            sleep(Duration::from_secs(3)).await;
            "late".to_owned()
        });
        // Poll only after the deadline passed.
        let cut = cut_at(late, deadline, || ready(true), terminal);
        tokio::time::advance(Duration::from_secs(10)).await;
        let items: Vec<String> = cut.collect().await;
        assert_eq!(items, ["cut:token_expired"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_revocation_ends_the_stream_at_the_next_recheck() {
        let revoked = Arc::new(AtomicBool::new(false));
        let checks = Arc::new(AtomicUsize::new(0));
        let recheck = {
            let revoked = revoked.clone();
            let checks = checks.clone();
            move || {
                checks.fetch_add(1, Ordering::SeqCst);
                ready(!revoked.load(Ordering::SeqCst))
            }
        };
        let deadline = deadline_in(3600, 10);
        let started = Instant::now();
        let flip = {
            let revoked = revoked.clone();
            tokio::spawn(async move {
                sleep(Duration::from_secs(25)).await;
                revoked.store(true, Ordering::SeqCst);
            })
        };
        let items: Vec<String> = cut_at(ticking(), deadline, recheck, terminal)
            .collect()
            .await;
        flip.await.unwrap();
        assert_eq!(items.last().unwrap(), "cut:access_revoked");
        // Revoked at t=25, noticed by the recheck at t=30.
        assert_eq!(Instant::now() - started, Duration::from_secs(30));
        assert_eq!(checks.load(Ordering::SeqCst), 3);
        assert!(!items.iter().any(|item| item == "event-30"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_recheck_cannot_hold_the_stream_open_past_the_deadline() {
        let deadline = deadline_in(12, 10);
        let started = Instant::now();
        // The recheck at t=10 hangs for an hour.
        let recheck = || async {
            sleep(Duration::from_secs(3600)).await;
            true
        };
        let items: Vec<String> = cut_at(ticking(), deadline, recheck, terminal)
            .collect()
            .await;
        assert_eq!(items.last().unwrap(), "cut:token_expired");
        assert_eq!(Instant::now() - started, Duration::from_secs(12));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_ends_on_its_own_gets_no_terminal_event() {
        let deadline = deadline_in(60, 10);
        let items: Vec<&str> = cut_at(
            stream::iter(["a", "b"]),
            deadline,
            || ready(true),
            |_| "cut",
        )
        .collect()
        .await;
        assert_eq!(items, ["a", "b"]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_already_expired_deadline_delivers_nothing() {
        let deadline = AccessDeadline::from_unix_expiry(
            time::OffsetDateTime::now_utc().unix_timestamp() - 5,
            Duration::from_secs(10),
        );
        let items: Vec<String> = cut_at(ticking(), deadline, || ready(true), terminal)
            .collect()
            .await;
        assert_eq!(items, ["cut:token_expired"]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_keeps_sub_second_precision() {
        let expires_at = 1_000_000;
        // 0.25s before the token's expiry second.
        let now = time::OffsetDateTime::from_unix_timestamp(expires_at).unwrap()
            - time::Duration::milliseconds(250);
        let started = Instant::now();
        let deadline =
            AccessDeadline::from_unix_expiry_at(expires_at, now, Duration::from_secs(10));
        assert_eq!(deadline.at - started, Duration::from_millis(250));
        // 1.75s before: whole and fractional seconds both survive.
        let now = now - time::Duration::milliseconds(1500);
        let deadline =
            AccessDeadline::from_unix_expiry_at(expires_at, now, Duration::from_secs(10));
        assert_eq!(deadline.at - started, Duration::from_millis(1750));
        // Already past: no time at all.
        let now = time::OffsetDateTime::from_unix_timestamp(expires_at + 1).unwrap();
        let deadline =
            AccessDeadline::from_unix_expiry_at(expires_at, now, Duration::from_secs(10));
        assert_eq!(deadline.at, started);
    }

    #[test]
    fn proxied_terminal_bytes_are_a_standalone_frame() {
        let bytes = CutReason::AccessRevoked.sse_bytes();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("\n\nevent: session.stream_error\ndata: "));
        assert!(text.ends_with("\n\n"));
        assert!(text.contains(r#""error":"access_revoked""#));
    }
}
