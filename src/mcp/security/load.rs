//! Load limits for the HTTP transport, behind authentication.
//!
//! [`fair_share_middleware`] caps the requests one client may have in
//! progress, so a single busy client cannot take every slot.
//! [`shed_load_middleware`] applies the concurrency limit and bounds the queue
//! in front of it: when the queue is full it answers `503` at once, in place
//! of letting requests wait until they time out.
//!
//! The concurrency limit is a semaphore taken inside the middleware, not a
//! `tower` limit layer. Such a layer takes its slot in `poll_ready`, which
//! `axum` middleware passes inwards, so the slot would be taken before
//! authentication has run.
//!
//! A tool call is a `POST` that may be answered with an event stream. The
//! response head of such a call is sent before the tool has run, so the share
//! and the queue count a `POST` until its response body ends. The stream a client
//! opens with `GET` stays open for the whole session and does no work, so it
//! is counted only until its head is sent.

use super::middleware::{client_ip, limiter_key};
use super::oidc::TokenClaims;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body::{Frame, SizeHint};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use tokio::sync::Semaphore;
use tracing::warn;

/// How long a refused client is asked to wait.
const RETRY_AFTER_SECS: &str = "1";

type InUse = Arc<Mutex<HashMap<String, usize>>>;

/// The map only changes under this lock in short, panic free sections, so a
/// poisoned lock still holds a usable map.
fn lock(in_use: &InUse) -> MutexGuard<'_, HashMap<String, usize>> {
    in_use.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Caps the requests each principal may have in progress. Only principals
/// with a request in progress are held, so the map cannot grow past that.
#[derive(Debug)]
pub(crate) struct PrincipalLimiter {
    limit: usize,
    in_use: InUse,
}

/// One request in progress for a principal, given back on drop.
#[derive(Debug)]
pub(crate) struct PrincipalPermit {
    in_use: InUse,
    /// `None` when the limiter is disabled and nothing was counted.
    key: Option<String>,
}

impl PrincipalLimiter {
    /// Limiter allowing `limit` requests at once per principal; 0 disables it.
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            in_use: InUse::default(),
        }
    }

    /// A permit for one request of `key`, or `None` when `key` has its share.
    pub(crate) fn try_acquire(&self, key: &str) -> Option<PrincipalPermit> {
        let mut permit = PrincipalPermit {
            in_use: self.in_use.clone(),
            key: None,
        };
        if self.limit > 0 {
            let mut in_use = lock(&self.in_use);
            let count = in_use.entry(key.to_string()).or_insert(0);
            if *count >= self.limit {
                return None;
            }
            *count += 1;
            permit.key = Some(key.to_string());
        }
        Some(permit)
    }
}

impl Drop for PrincipalPermit {
    fn drop(&mut self) {
        let Some(key) = &self.key else { return };
        let mut in_use = lock(&self.in_use);
        if let Some(count) = in_use.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                in_use.remove(key);
            }
        }
    }
}

/// The concurrency limit and the bounded queue in front of it.
#[derive(Debug)]
pub(crate) struct Admission {
    /// One permit for each request that may run.
    slots: Semaphore,
    /// Requests that may run or wait together.
    capacity: usize,
    admitted: Arc<AtomicUsize>,
}

/// One admitted request, given back on drop.
#[derive(Debug)]
struct Admitted(Arc<AtomicUsize>);

impl Admission {
    /// Admit `max_concurrent` running requests and `max_queue` waiting ones.
    pub(crate) fn new(max_concurrent: usize, max_queue: usize) -> Self {
        Self {
            slots: Semaphore::new(max_concurrent),
            capacity: max_concurrent.saturating_add(max_queue),
            admitted: Arc::default(),
        }
    }

    fn try_admit(&self) -> Option<Admitted> {
        let before = self.admitted.fetch_add(1, Ordering::SeqCst);
        // Dropped, and so given back at once, when there is no room.
        let admitted = Admitted(self.admitted.clone());
        (before < self.capacity).then_some(admitted)
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Who a request counts against: the token subject in OIDC mode, else the
/// client address.
fn principal(request: &Request<Body>) -> String {
    match request.extensions().get::<TokenClaims>() {
        Some(claims) if !claims.subject.is_empty() => format!("subject {}", claims.subject),
        _ => client_ip(request).map_or_else(
            || "unknown address".to_string(),
            |ip| format!("address {}", limiter_key(ip)),
        ),
    }
}

/// Answers `429` to a principal that has its share of requests in progress.
pub(crate) async fn fair_share_middleware(
    State(limiter): State<Arc<PrincipalLimiter>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let key = principal(&request);
    let Some(permit) = limiter.try_acquire(&key) else {
        warn!(
            client = key.as_str(),
            limit = limiter.limit,
            "client has its share of requests in progress; answering 429"
        );
        return refuse(StatusCode::TOO_MANY_REQUESTS, "Too Many Requests");
    };
    run_holding(permit, request, next).await
}

/// Waits for a slot, or answers `503` when the queue is full.
pub(crate) async fn shed_load_middleware(
    State(admission): State<Arc<Admission>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(admitted) = admission.try_admit() else {
        warn!(capacity = admission.capacity, "request queue is full; answering 503");
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable");
    };
    let Ok(_slot) = admission.slots.acquire().await else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable");
    };
    run_holding(admitted, request, next).await
}

fn refuse(status: StatusCode, text: &'static str) -> Response {
    (status, [(header::RETRY_AFTER, RETRY_AFTER_SECS)], text).into_response()
}

/// Run the request and keep `permit` until it is done: for a `POST`, until
/// the response body has been sent or the client has gone.
async fn run_holding<P: Send + Unpin + 'static>(permit: P, request: Request<Body>, next: Next) -> Response {
    let is_call = request.method() == Method::POST;
    let response = next.run(request).await;
    if !is_call {
        return response;
    }
    response.map(|inner| Body::new(HeldBody { inner, _permit: permit }))
}

/// A response body that keeps a permit until it is dropped.
struct HeldBody<P> {
    inner: Body,
    _permit: P,
}

impl<P: Unpin> HttpBody for HeldBody<P> {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_principal_gets_its_share_back_when_a_permit_is_dropped() {
        let limiter = PrincipalLimiter::new(2);
        let first = limiter.try_acquire("a").expect("first");
        let _second = limiter.try_acquire("a").expect("second");
        assert!(limiter.try_acquire("a").is_none(), "a has its share");
        assert!(limiter.try_acquire("b").is_some(), "b is unaffected");
        drop(first);
        assert!(limiter.try_acquire("a").is_some());
        assert_eq!(lock(&limiter.in_use).len(), 1, "idle principals are forgotten");
    }

    #[test]
    fn a_limit_of_zero_counts_nothing() {
        let limiter = PrincipalLimiter::new(0);
        let permits: Vec<_> = (0..100).map(|_| limiter.try_acquire("a")).collect();
        assert!(permits.iter().all(Option::is_some));
        assert!(lock(&limiter.in_use).is_empty());
    }

    #[test]
    fn admission_counts_running_and_waiting_requests() {
        let admission = Admission::new(1, 1);
        let running = admission.try_admit().expect("runs");
        let _waiting = admission.try_admit().expect("waits");
        for _ in 0..3 {
            assert!(admission.try_admit().is_none(), "a refused request takes no room");
        }
        drop(running);
        assert!(admission.try_admit().is_some());
    }
}
