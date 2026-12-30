//! Gateway.
//!
//! Implements the local HTTP gateway: exact/prefix route matching and
//! raw URI mapping from immutable route snapshots, streaming HTTP/1.1
//! forwarding in both directions, cancellation and error recovery, the
//! reserved `/api/directory` control route, and the raw TCP redirect paths. A
//! leading `/node:<reference>` selector picks a remote owner for HTTP forwarding
//! or a local TCP mapping. Path and mapping contracts are recorded in
//! `.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md`.
//!
//! The gateway reads snapshots through [`SnapshotProvider`] and never touches
//! SQLite or service files. TCP listen-and-forward and port allocation live
//! in `nexcab-daemon`; this crate classifies TCP redirects and
//! delegates remote resolution through [`TcpEntryResolver`]. Inbound
//! credential validation is optional and daemon-injected through
//! [`auth::CredentialValidator`]; the shared entry decision in [`auth`] is
//! the single point where access control and authentication meet.
//!
//! Upstream forwarding supports plain `http://` and `https://` upstreams;
//! HTTPS dials use the operating system trust store only (no in-software CA
//! configuration), verify the registered authority as the certificate
//! identity, offer the standard ALPN `http/1.1` only and never downgrade to
//! plaintext. Trust-root loading runs on the bounded [`TrustLoader`] pool so
//! synchronous OS trust I/O never blocks the current-thread runtimes.

pub mod auth;
mod http;
pub mod lifecycle;
pub mod mapping;
pub mod pool;
pub mod remote;
pub mod server;
pub mod tcp;
mod tls;
pub mod trust;
pub mod ws;

pub use auth::{
    CredentialOutcome, CredentialValidator, EntryContext, EntryDecision, GATEWAY_COOKIE_NAME,
    MAX_CREDENTIAL_LEN, TOKEN_QUERY_PARAM, decide_entry,
};
pub use http::BoxBody;
pub use lifecycle::{
    DRAIN_HARD_DEADLINE, FAILURE_ADMIN, FAILURE_CLEANUP, FAILURE_CONTROL_LOST,
    FAILURE_DRAIN_TIMEOUT, FAILURE_HEALTH_PROBE, FAILURE_LISTENER, FAILURE_LOG_FLUSH, FAILURE_NODE,
    FAILURE_PANIC, FAILURE_STARTUP, FAILURE_STORAGE_CLOSE, FAILURE_TASK_COLLECT_TIMEOUT,
    FAILURE_TASK_PANIC, FAILURE_TASKS_ABORTED, FAILURE_TASKS_REMAIN, FAILURE_THREAD_EXIT,
    FAILURE_THREAD_TARGET, FAILURE_THREADS_UNJOINED, FAILURE_TOTAL_BUDGET, GATEWAY_DRAIN_BUDGET,
    SignalCheck, StopCause, StopCoordinator, StopRecord, THREAD_TARGET, TOTAL_SHUTDOWN_BUDGET,
    TimelineOverruns, assess_completion_times, deadline_exceeded, drain_deadline_for,
    elapsed_since, task_collection_deadline_for, thread_target_for, total_deadline_for,
};
pub use mapping::{
    GATEWAY_PREFIX, GatewayResolution, ServiceRoute, classify_public_path, map_service_route,
    parse_request_target, render_directory_json, route_request, upstream_authority,
};
pub use pool::{
    AcquireError, CallerDomain, DEFAULT_CONNECTION_LIFETIME, DEFAULT_GLOBAL_IDLE,
    DEFAULT_GLOBAL_IN_FLIGHT, DEFAULT_GLOBAL_QUEUED, DEFAULT_IDLE_TIMEOUT,
    DEFAULT_PER_SERVICE_IDLE, DEFAULT_PER_SERVICE_IN_FLIGHT, DEFAULT_PER_SERVICE_QUEUED,
    DEFAULT_REAP_INTERVAL, DEFAULT_WAIT_BUDGET, DialFuture, KeyStats, Lease, PoolKey, PoolLimits,
    PoolStats, UpstreamDialer, UpstreamPool,
};
pub use remote::{
    OwnerForwardPolicy, RemoteNodeRouter, RemoteRouteError, RemoteStream, RequestMeta,
    forward_owner_request, forward_owner_request_with_policy, plain_error_response,
    serve_authorized_stream,
};
pub use server::{
    COPY_BUFFER_BYTES, DEFAULT_GATEWAY_DRAIN_BUDGET, DEFAULT_GATEWAY_HARD_CUTOFF,
    DEFAULT_MAX_CONCURRENT_CONNECTIONS, DEFAULT_MAX_CONNECTION_BUFFER_BYTES, GatewayLimits,
    GatewayListener, GatewayServeOutcome, GatewayServer, MAX_CHUNK_LINE_BYTES,
    MAX_CHUNK_TRAILER_BYTES, MAX_HEADER_COUNT, MAX_HEADER_LINE_BYTES, MAX_REQUEST_HEAD_BYTES,
    MAX_RESPONSE_HEAD_BYTES, REMOTE_NO_PROGRESS_TIMEOUT, REMOTE_UPSTREAM_CONNECT_TIMEOUT,
    SnapshotProvider, UPSTREAM_CONNECT_TIMEOUT, proxy_service_direct,
};
pub use tcp::{TcpEntryResolver, TcpRedirectError, TcpRedirectFuture};
pub use tls::connect_https_upstream;
pub use trust::{TRUST_LOAD_WORKERS, TRUST_QUEUE_CAPACITY, TrustLoader};
pub use ws::{
    DEFAULT_MAX_CONCURRENT_WS_SESSIONS, OwnerWsContext, WS_CLOSE_BUDGET, WS_NO_PROGRESS_TIMEOUT,
    WS_RELAY_BUFFER_BYTES, WS_UPSTREAM_HANDSHAKE_TIMEOUT, WsAdmission, WsEntrySessions,
    WsHandshake, WsLimits, WsPolicyRejection, WsRequestRejection, WsSessionGuard,
    WsSessionRegistration, evaluate_ws_policy, parse_ws_handshake, serve_owner_ws_stream,
    websocket_accept,
};
