//! Transport layer prototype.
//!
//! The prototype establishes one SSH session over a single TCP connection using
//! `russh`, authenticates both node keys with SSH public-key authentication, and
//! opens on-demand bidirectional business streams as SSH session channels.
//! Either side of an authenticated session can open a stream independently:
//! after one side dials, the passive side opens channels directly with the SSH
//! server handle (no control-channel coordination is required).
//!
//! Channel timing:
//!
//! 1. The active side opens one TCP connection and both sides exchange SSH
//!    identification strings, perform key exchange, and verify the pinned host
//!    key (`check_server_key`).
//! 2. The active side authenticates with its node key; the passive side accepts
//!    only public keys in its authorized peer list.
//! 3. After authentication, either side calls [`TransportSession::open_stream`]
//!    to open one `session` channel on demand; the peer receives the matching
//!    [`TransportStream`] from [`TransportSession::accept_stream`].
//! 4. Data flows in both directions on every stream; closing or dropping one
//!    stream closes only that channel and leaves the session and other streams
//!    usable.
//! 5. When the pending incoming stream queue is full, excess channels are
//!    rejected or closed instead of waiting inside the SSH callback, so the
//!    session keeps serving existing streams; once the queue drains, new
//!    channels are accepted again.
//! 6. Handshake timeouts, cancelled [`dial`]/[`TransportListener::accept`]
//!    futures, and dropped [`TransportSession`] values shut down the
//!    underlying TCP connection so the peer observes EOF in bounded time.
//!
//! Service invocation metadata carried inside a business channel, the `hello`
//! handshake, capability negotiation, and the control channel message format
//! are not part of this prototype.

mod client;
mod connection;
pub mod enrollment;
mod keys;
mod server;
mod session;

pub use client::{ClientConfig, ServerKeyPin, dial};
pub use keys::{
    ENROLLMENT_PROOF_NAMESPACE, INVITE_TOKEN_NAMESPACE, InviteTokenClaims, MAX_TOKEN_BYTES,
    NodeKeypair, invite_nonce_hash, node_id_for_public_key, parse_invite_token_claims,
    parse_public_key, public_key_fingerprint, public_key_openssh, random_hex, sha256_hex,
    sign_enrollment_proof, sign_invite_token, sign_restricted_invite_token,
    verify_enrollment_proof, verify_invite_token,
};
pub use russh::keys::PublicKey;
pub use server::{ServerConfig, TransportListener};
pub use session::{
    AuthenticatedPeer, ChannelCloseWatcher, ChannelPeerState, TransportSession, TransportStream,
};

/// SSH user name used by the prototype for public-key authentication.
pub(crate) const AUTH_USER: &str = "nexcab";

/// Maximum number of peer-opened streams queued for `accept_stream`.
///
/// When the queue is full, channels opened by the peer are rejected on the
/// passive side (`CHANNEL_OPEN_FAILURE`) or closed immediately on the active
/// side, without blocking the SSH session event loop or existing streams.
pub const INCOMING_STREAM_QUEUE: usize = 64;

/// Errors returned by the transport prototype.
#[derive(Debug)]
pub enum TransportError {
    /// TCP listener or connection error.
    Io(std::io::Error),
    /// SSH protocol error reported by russh.
    Ssh(russh::Error),
    /// Node key generation or key parsing error.
    Key(russh::keys::ssh_key::Error),
    /// The private key uses an algorithm other than Ed25519.
    UnsupportedKeyAlgorithm,
    /// The server rejected the client node key.
    AuthenticationRejected,
    /// The peer host key did not match the configured public key or pin.
    PinMismatch,
    /// The connection ended before the session was authenticated.
    HandshakeFailed,
    /// The peer did not complete a handshake phase within the configured timeout.
    HandshakeTimeout,
    /// Enrollment input was malformed or failed cryptographic verification.
    InvalidInput(String),
    /// The session is no longer able to carry streams.
    SessionClosed,
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "transport I/O error: {error}"),
            Self::Ssh(error) => write!(f, "SSH protocol error: {error}"),
            Self::Key(error) => write!(f, "SSH key error: {error}"),
            Self::UnsupportedKeyAlgorithm => {
                write!(f, "node identity keys must use the Ed25519 algorithm")
            }
            Self::AuthenticationRejected => write!(f, "peer rejected node key authentication"),
            Self::PinMismatch => write!(f, "peer host key did not match the pinned key or pin"),
            Self::HandshakeFailed => write!(f, "connection ended before authentication completed"),
            Self::HandshakeTimeout => write!(f, "peer did not complete handshake in time"),
            Self::SessionClosed => write!(f, "transport session is closed"),
            Self::InvalidInput(message) => write!(f, "invalid enrollment input: {message}"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Ssh(error) => Some(error),
            Self::Key(error) => Some(error),
            Self::UnsupportedKeyAlgorithm
            | Self::AuthenticationRejected
            | Self::PinMismatch
            | Self::HandshakeFailed
            | Self::HandshakeTimeout
            | Self::SessionClosed => None,
            Self::InvalidInput(_) => None,
        }
    }
}

impl From<std::io::Error> for TransportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<russh::Error> for TransportError {
    fn from(error: russh::Error) -> Self {
        Self::Ssh(error)
    }
}

impl From<russh::keys::ssh_key::Error> for TransportError {
    fn from(error: russh::keys::ssh_key::Error) -> Self {
        Self::Key(error)
    }
}
