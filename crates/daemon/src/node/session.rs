//! CAB-010 SSH session handshake, protocol negotiation and dispatcher.
//!
//! The active dialer opens exactly one control stream and both sides exchange
//! `hello` followed by `session.ready` (protocol 1.0). The dispatcher verifies
//! the claimed node id against the SSH-authenticated peer, negotiates the
//! protocol version and capabilities, assigns a local session generation and
//! dispatches `session.heartbeat` events per generation. Business streams are classified after Ready by the initial
//! `service.invoke` frame; admission and call replies belong to CAB-014.
//!
//! Periodic heartbeat sending, node TTL expiry, offline state and reconnection
//! belong to CAB-011 (PeerManager) and are intentionally not implemented here.

mod dispatch;
mod handshake;
mod hub;
mod io;
mod types;

pub use dispatch::DispatchedSession;
pub use handshake::SessionDispatcher;
pub use hub::SessionHub;
pub use io::{read_node_message, write_node_message};
pub use types::{
    BUSINESS_CLASSIFY_TIMEOUT, CloseReason, HandshakeConfig, NegotiatedSession, ReadySession,
    SESSION_HANDSHAKE_TIMEOUT, SessionError, SessionEvent,
};
