//! Cross-node service routing hooks used by `/node:{node_ref}/api` requests.
//!
//! The gateway itself stays transport-agnostic: the daemon supplies a
//! [`RemoteNodeRouter`] that performs entry-side authorization, remote
//! directory matching and owner admission, returning a raw byte stream after
//! the owner accepted the invocation. All HTTP parsing, framing and forwarding
//! then runs through the same gateway pipeline as local requests.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use hyper::Request;
use hyper::Response;
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

pub use crate::http::RequestMeta;
use crate::http::{self, BoxBody};
use crate::mapping::ServiceRoute;
use crate::server::{
    GatewayLimits, REMOTE_NO_PROGRESS_TIMEOUT, REMOTE_UPSTREAM_CONNECT_TIMEOUT, preflight_options,
    proxy_service_direct_with_timeouts,
};
use crate::trust::TrustLoader;

/// Boxed bidirectional byte stream to an owner node after admission.
pub trait RemoteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RemoteStream for T {}

/// Failure from entry-side routing or owner admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteRouteError {
    /// The user-facing reference matched no node.
    NodeNotFound,
    /// The user-facing reference matched multiple distinct nodes.
    AmbiguousNodeReference,
    /// Missing outbound relation, revoked grant or owner rejected as unauthorized.
    Unauthorized,
    /// Unmatched service or owner-side service not found.
    NotFound,
    /// No ready session or unsynchronized remote directory.
    Unavailable,
    /// Invocation budget or queue is exhausted.
    Overloaded,
    /// Owner could not reach the upstream.
    UpstreamFailure,
    /// Peer violated the service invocation protocol.
    ProtocolError,
    /// Admission or upstream deadline expired.
    Deadline,
    /// WebSocket is not available for this invocation: the entry session
    /// did not negotiate the `websocket` capability (rejected before any
    /// business stream opens), or the owner reported `not_implemented`.
    /// Maps to HTTP 501.
    NotImplemented,
}

/// Future returned by a [`RemoteNodeRouter`] opening one service channel.
pub type RemoteOpenFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn RemoteStream>, RemoteRouteError>> + Send + 'a>>;

/// Entry-side router opening an admitted byte stream to `node_ref`.
pub trait RemoteNodeRouter: Send + Sync {
    /// Resolves, authorizes and forwards one invocation, returning the stream
    /// positioned after `service.accept`.
    fn open_service<'a>(&'a self, node_ref: &'a str, service_path: &'a str)
    -> RemoteOpenFuture<'a>;

    /// Resolves, authorizes and opens one cross-node WebSocket invocation,
    /// returning the stream positioned after the explicit
    /// `service.accept {upgrade:"websocket"}` confirmation.
    ///
    /// The current Ready session generation of `node_ref` must have
    /// negotiated the `websocket` capability; otherwise the request is
    /// rejected before any business stream opens (`NotImplemented`, HTTP
    /// 501) and never degraded to a plain invoke. A plain empty
    /// `service.accept` is never treated as WebSocket admission.
    fn open_service_ws<'a>(
        &'a self,
        node_ref: &'a str,
        service_path: &'a str,
    ) -> RemoteOpenFuture<'a>;
}

/// Serves one HTTP/1.1 connection over an already-authorized byte stream.
pub async fn serve_authorized_stream<S, F, Fut>(
    stream: S,
    handler: F,
    stop: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Response<BoxBody>, Infallible>> + Send + 'static,
{
    let options = preflight_options(GatewayLimits::default());
    http::serve_connection(stream, handler, options, stop).await
}

/// Builds a plain-text local error response with `Connection: close`.
pub fn plain_error_response(status: u16, body: &'static [u8]) -> Response<BoxBody> {
    let mut response = Response::new(http::full_body(body));
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::BAD_GATEWAY);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        hyper::header::CONNECTION,
        hyper::header::HeaderValue::from_static("close"),
    );
    response
}

/// Owner-side forwarding timeouts for one cross-node invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerForwardPolicy {
    /// Deadline for connecting to the local upstream (default 5 s).
    pub connect_timeout: Duration,
    /// Deadline without request/response progress before the invocation fails
    /// with HTTP 504 (before response head) or is truncated (after head).
    pub no_progress_timeout: Duration,
}

impl Default for OwnerForwardPolicy {
    fn default() -> Self {
        Self {
            connect_timeout: REMOTE_UPSTREAM_CONNECT_TIMEOUT,
            no_progress_timeout: REMOTE_NO_PROGRESS_TIMEOUT,
        }
    }
}

/// Forwards one owner-side request with an explicit timeout policy.
///
/// `trust` is the bounded trust-loading pool used by HTTPS dials; the
/// connect deadline covers queue waiting, trust loading, DNS, TCP and the
/// TLS handshake without ever resetting.
pub async fn forward_owner_request_with_policy(
    request: Request<Incoming>,
    route: ServiceRoute,
    policy: OwnerForwardPolicy,
    trust: &TrustLoader,
) -> Response<BoxBody> {
    proxy_service_direct_with_timeouts(
        request,
        route,
        policy.connect_timeout,
        policy.no_progress_timeout,
        trust,
    )
    .await
}

/// Forwards one owner-side request to a resolved local service route using the
/// default cross-node timeout policy.
pub async fn forward_owner_request(
    request: Request<Incoming>,
    route: ServiceRoute,
    trust: &TrustLoader,
) -> Response<BoxBody> {
    forward_owner_request_with_policy(request, route, OwnerForwardPolicy::default(), trust).await
}
