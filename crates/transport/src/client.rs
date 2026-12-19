//! Active SSH transport dialer.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::Channel;
use russh::client::{
    Config as ClientSshConfig, Handler as ClientHandlerTrait, Msg as ClientMsg,
    Session as ClientSession,
};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout_at;

use crate::connection::split_shutdown_handle;
use crate::keys::public_key_fingerprint;
use crate::server::DEFAULT_HANDSHAKE_TIMEOUT;
use crate::session::{
    AuthenticatedPeer, ChannelPeerStates, SessionHandle, StreamOrder, TransportSession,
    TransportStream,
};
use crate::{AUTH_USER, INCOMING_STREAM_QUEUE, TransportError};

/// Expected identity of the peer host key before a dial completes.
#[derive(Clone)]
pub enum ServerKeyPin {
    /// Exact public key pinned for the peer.
    PublicKey(PublicKey),
    /// OpenSSH SHA-256 fingerprint (`SHA256:...`) pinned for the peer.
    Fingerprint(String),
}

impl std::fmt::Debug for ServerKeyPin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicKey(key) => formatter
                .debug_tuple("ServerKeyPin::PublicKey")
                .field(&public_key_fingerprint(key))
                .finish(),
            Self::Fingerprint(pin) => formatter
                .debug_tuple("ServerKeyPin::Fingerprint")
                .field(pin)
                .finish(),
        }
    }
}

/// Configuration for dialing a peer transport endpoint with a node key.
pub struct ClientConfig {
    client_key: PrivateKey,
    pin: ServerKeyPin,
    handshake_timeout: Duration,
}

impl ClientConfig {
    /// Creates a configuration with the local node key and the pinned peer host key.
    pub fn new(client_key: PrivateKey, expected_server_key: PublicKey) -> Self {
        Self {
            client_key,
            pin: ServerKeyPin::PublicKey(expected_server_key),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Creates a configuration pinned to a peer host key SHA-256 fingerprint.
    ///
    /// The fingerprint must be an OpenSSH `SHA256:...` fingerprint; an empty
    /// or malformed pin is rejected before any connection is attempted.
    pub fn with_fingerprint(
        client_key: PrivateKey,
        fingerprint: &str,
    ) -> Result<Self, TransportError> {
        if !fingerprint.starts_with("SHA256:") || fingerprint.len() > 256 {
            return Err(TransportError::InvalidInput(
                "fingerprint pin must be an OpenSSH SHA256: fingerprint".to_owned(),
            ));
        }
        Ok(Self {
            client_key,
            pin: ServerKeyPin::Fingerprint(fingerprint.to_owned()),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        })
    }

    /// Overrides the timeout applied to key exchange and authentication.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }
}

/// Opens one TCP connection, authenticates with the node key, and returns the session.
///
/// The returned session can open business streams itself, and the peer on the
/// accepted side can also open streams independently on the same connection.
pub async fn dial(
    addr: SocketAddr,
    config: ClientConfig,
) -> Result<TransportSession, TransportError> {
    let (incoming_tx, incoming_rx) = mpsc::channel(INCOMING_STREAM_QUEUE);
    let order = Arc::new(StreamOrder::new());
    let states = Arc::new(ChannelPeerStates::new());
    let observed_server_key = Arc::new(Mutex::new(None));
    let pin_mismatch = Arc::new(AtomicBool::new(false));
    let handler = ClientHandler {
        pin: config.pin.clone(),
        observed_server_key: Arc::clone(&observed_server_key),
        pin_mismatch: Arc::clone(&pin_mismatch),
        incoming: incoming_tx,
        order: Arc::clone(&order),
        states: Arc::clone(&states),
    };
    let ssh_config = Arc::new(ClientSshConfig::default());

    let deadline = tokio::time::Instant::now() + config.handshake_timeout;
    let connection = timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    connection.set_nodelay(true)?;
    // `closer` closes the TCP connection on every error, timeout, or when the
    // dial future is cancelled, including after russh spawned its session task.
    let (connection, mut closer) = split_shutdown_handle(connection)?;
    let mut handle = match timeout_at(
        deadline,
        russh::client::connect_stream(ssh_config, connection, handler),
    )
    .await
    {
        Ok(Ok(handle)) => handle,
        Ok(Err(error)) => {
            if pin_mismatch.load(Ordering::SeqCst) {
                return Err(TransportError::PinMismatch);
            }
            return Err(error);
        }
        Err(_) => return Err(TransportError::HandshakeTimeout),
    };

    let key = PrivateKeyWithHashAlg::new(Arc::new(config.client_key), None);
    let result = timeout_at(deadline, handle.authenticate_publickey(AUTH_USER, key))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    if !result.success() {
        return Err(TransportError::AuthenticationRejected);
    }

    // Derive the peer identity from the host key actually verified during the
    // key exchange, never from an unverified expectation supplied by a caller.
    let server_key = observed_server_key
        .lock()
        .expect("observed server key")
        .take()
        .ok_or(TransportError::HandshakeFailed)?;
    let peer = AuthenticatedPeer::from_public_key(&server_key)?;

    Ok(TransportSession::new(
        SessionHandle::Client(handle),
        incoming_rx,
        None,
        closer.take(),
        peer,
        order,
        states,
    ))
}

pub(crate) struct ClientHandler {
    pin: ServerKeyPin,
    observed_server_key: Arc<Mutex<Option<PublicKey>>>,
    pin_mismatch: Arc<AtomicBool>,
    incoming: mpsc::Sender<TransportStream>,
    order: Arc<StreamOrder>,
    states: Arc<ChannelPeerStates>,
}

impl Drop for ClientHandler {
    fn drop(&mut self) {
        // Runs when the russh client session task ends (normal or abnormal
        // disconnect): every channel watcher resolves and tracking records
        // are reclaimed.
        self.states.close_all();
    }
}

impl ClientHandlerTrait for ClientHandler {
    type Error = TransportError;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let russh::keys::PublicKeyOrCertificate::PublicKey {
            key: server_public_key,
            ..
        } = server_public_key
        else {
            return Ok(false);
        };
        let matches = match &self.pin {
            ServerKeyPin::PublicKey(expected) => server_public_key == expected,
            ServerKeyPin::Fingerprint(pin) => &public_key_fingerprint(server_public_key) == pin,
        };
        if matches {
            *self
                .observed_server_key
                .lock()
                .expect("observed server key") = Some(server_public_key.clone());
            Ok(true)
        } else {
            self.pin_mismatch.store(true, Ordering::SeqCst);
            Ok(false)
        }
    }

    async fn server_channel_open_session(
        &mut self,
        channel: Channel<ClientMsg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        // Confirm the server-initiated channel before delivering it. A full
        // queue is handled by closing the excess channel
        // immediately instead of awaiting capacity in the session event loop.
        // On `Err`, the rejected stream is dropped here and sends
        // CHANNEL_CLOSE for this channel only.
        reply.accept().await;
        let open_seq = self.order.register_peer_channel(channel.id());
        let _ = self.incoming.try_send(TransportStream::from_client(
            channel,
            Some(open_seq),
            Arc::clone(&self.states),
        ));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        self.order.on_data(channel, data.len());
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        // Peer half-close: the channel stays open in the reverse direction.
        self.states.record_eof(channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        // Peer full close: both directions are gone.
        self.states.record_close(channel);
        Ok(())
    }

    async fn exit_status(
        &mut self,
        channel: russh::ChannelId,
        exit_status: u32,
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        // SSH-server side (entry) sends the reserved completion status after
        // its EOF and before CHANNEL_CLOSE; early/wrong values are ignored.
        if exit_status == crate::session::TCP_COMPLETION_EXIT_STATUS {
            self.states.record_completion(channel);
        }
        Ok(())
    }
}
