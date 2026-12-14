//! Node and management protocols.
//!
//! Node MessagePack messages, management messages, versions, and error types.
//! The node protocol baseline is 1.0: bounded length-prefixed MessagePack
//! frames ([`node_frame`]), named-map messages ([`node_message`]), and
//! major/minor plus capability negotiation ([`version`]). The management
//! protocol keeps its bounded local IPC frame and minimal ping/pong message
//! from CAB-002 until CAB-006 defines the full management messages.

pub mod admin;
pub mod frame;
pub mod node_frame;
pub mod node_message;
mod raw_value;
pub mod version;
