//! Node and management protocols.
//!
//! Node MessagePack messages, management messages, versions, and error types.
//! The node protocol baseline is 1.0: bounded length-prefixed MessagePack
//! frames ([`framing`]), named-map messages ([`message`]), and
//! major/minor plus capability negotiation ([`version`]). The local management
//! protocol ([`admin`]) keeps the bounded local IPC frame and
//! defines the versioned request/response messages.

pub mod admin;
pub mod cidr;
pub mod enrollment;
pub mod frame;
pub mod framing;
pub mod message;
mod raw;
pub mod version;
