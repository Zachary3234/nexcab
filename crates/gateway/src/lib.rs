//! Gateway.
//!
//! Implements the CAB-008 local HTTP gateway: exact/prefix route matching and
//! raw URI mapping from immutable route snapshots, streaming HTTP/1.1
//! forwarding in both directions, cancellation and error recovery, and the
//! reserved `/api/directory` control route. Path and mapping contracts are
//! recorded in `.agents/notes/decisions/2026-12-14-HTTP网关路径与映射契约.md`.
//!
//! The gateway reads snapshots through [`SnapshotProvider`] and never touches
//! SQLite or service files. TCP listen-and-forward belongs to CAB-016 and is
//! not part of this crate yet.

pub mod mapping;
pub mod server;

pub use mapping::{
    GATEWAY_PREFIX, GatewayResolution, ServiceRoute, classify_public_path, map_service_route,
    parse_request_target, render_directory_json, route_request, upstream_authority,
};
pub use server::{GatewayServer, SnapshotProvider};
