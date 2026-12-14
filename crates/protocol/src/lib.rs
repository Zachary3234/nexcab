//! Node and management protocols.
//!
//! Node MessagePack messages, management messages, versions, and error types.
//! The node protocol baseline is 1.0: bounded length-prefixed MessagePack
//! frames ([`node_frame`]), named-map messages ([`node_message`]), and
//! major/minor plus capability negotiation ([`version`]). The local management
//! protocol ([`admin`]) keeps the bounded local IPC frame from CAB-002 and
//! defines the versioned request/response messages of CAB-006.

pub mod admin;
pub mod frame;
pub mod node_frame;
pub mod node_message;
mod raw_value;
pub mod version;
