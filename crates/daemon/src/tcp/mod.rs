//! TCP service mapping persistence and automatic port allocation.
//!
//! The module owns the `tcp_mappings` table (schema v5) and the automatic
//! allocation rules over `[daemon].tcp_pool`. Loopback listener lifecycle,
//! directory-driven creation/removal and traffic forwarding are implemented by
//! the TCP listener and forwarding tasks through the [`mapping::PortBinder`]
//! boundary defined here.

pub mod mapping;
