//! Active SSH transport dialer.

use std::net::SocketAddr;
use std::sync::Arc;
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
use crate::server::DEFAULT_HANDSHAKE_TIMEOUT;
use crate::session::{
    AuthenticatedPeer, SessionHandle, StreamOrder, TransportSession, TransportStream,
};
use crate::{AUTH_USER, INCOMING_STREAM_QUEUE, TransportError};

/// Configuration for dialing a peer transport endpoint with a node key.
pub struct ClientConfig {
    client_key: PrivateKey,
    expected_server_key: PublicKey,
    handshake_timeout: Duration,
}

impl ClientConfig {
    /// Creates a configuration with the local node key and the pinned peer host key.
    pub fn new(client_key: PrivateKey, expected_server_key: PublicKey) -> Self {
        Self {
            client_key,
            expected_server_key,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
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
    let peer = AuthenticatedPeer::from_public_key(&config.expected_server_key)?;
    let order = Arc::new(StreamOrder::new());
    let handler = ClientHandler {
        expected_server_key: config.expected_server_key.clone(),
        incoming: incoming_tx,
        order: Arc::clone(&order),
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
    let mut handle = timeout_at(
        deadline,
        russh::client::connect_stream(ssh_config, connection, handler),
    )
    .await
    .map_err(|_| TransportError::HandshakeTimeout)??;

    let key = PrivateKeyWithHashAlg::new(Arc::new(config.client_key), None);
    let result = timeout_at(deadline, handle.authenticate_publickey(AUTH_USER, key))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    if !result.success() {
        return Err(TransportError::AuthenticationRejected);
    }

    Ok(TransportSession::new(
        SessionHandle::Client(handle),
        incoming_rx,
        None,
        closer.take(),
        peer,
        order,
    ))
}

pub(crate) struct ClientHandler {
    expected_server_key: PublicKey,
    incoming: mpsc::Sender<TransportStream>,
    order: Arc<StreamOrder>,
}

impl ClientHandlerTrait for ClientHandler {
    type Error = TransportError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(server_public_key == &self.expected_server_key)
    }

    async fn server_channel_open_session(
        &mut self,
        channel: Channel<ClientMsg>,
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        // russh confirms a server-initiated channel before invoking this
        // callback, so a full queue is handled by closing the excess channel
        // immediately instead of awaiting capacity in the session event loop.
        // On `Err`, the rejected stream is dropped here and sends
        // CHANNEL_CLOSE for this channel only.
        let open_seq = self.order.register_peer_channel(channel.id());
        let _ = self
            .incoming
            .try_send(TransportStream::from_client(channel, Some(open_seq)));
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
}
