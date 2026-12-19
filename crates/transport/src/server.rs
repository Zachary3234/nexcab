//! Passive SSH transport listener.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::Sig;
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{
    Auth, Config as ServerSshConfig, Handler as ServerHandler, Msg as ServerMsg,
    Session as ServerSession,
};
use russh::{Channel, MethodKind, MethodSet};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};

use crate::connection::split_shutdown_handle;
use crate::session::{
    AuthenticatedPeer, ChannelPeerStates, SessionHandle, StreamOrder, TransportSession,
    TransportStream,
};
use crate::{AUTH_USER, INCOMING_STREAM_QUEUE, TransportError};

/// Default deadline covering key exchange and authentication together.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for the passive side of the SSH transport prototype.
pub struct ServerConfig {
    host_key: PrivateKey,
    authorized_client_keys: Vec<PublicKey>,
    handshake_timeout: Duration,
}

impl ServerConfig {
    /// Creates a configuration with a host key and the authorized peer public keys.
    pub fn new(host_key: PrivateKey, authorized_client_keys: Vec<PublicKey>) -> Self {
        Self {
            host_key,
            authorized_client_keys,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Overrides the deadline covering key exchange and authentication.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    fn ssh_config(&self) -> ServerSshConfig {
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::PublicKey);
        ServerSshConfig {
            keys: vec![self.host_key.clone()],
            methods,
            ..Default::default()
        }
    }
}

/// A TCP listener that accepts SSH sessions from peers on a single connection each.
pub struct TransportListener {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    accepted_connections: Arc<AtomicUsize>,
}

impl TransportListener {
    /// Binds the listener on `addr`.
    pub async fn bind(addr: SocketAddr, config: ServerConfig) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            accepted_connections: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Returns the bound local address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.listener.local_addr().map_err(TransportError::Io)
    }

    /// Returns how many TCP connections this listener has accepted so far.
    pub fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }

    /// Accepts one TCP connection and waits until the SSH session is authenticated.
    pub async fn accept(&self) -> Result<TransportSession, TransportError> {
        let (connection, _peer) = self.listener.accept().await?;
        connection.set_nodelay(true)?;
        // `closer` closes the TCP connection when this call returns an error,
        // times out, or the accept future is dropped, so background session
        // tasks cannot keep an abandoned connection alive.
        let (connection, mut closer) = split_shutdown_handle(connection)?;
        self.accepted_connections.fetch_add(1, Ordering::SeqCst);
        let deadline = tokio::time::Instant::now() + self.config.handshake_timeout;

        let (incoming_tx, incoming_rx) = mpsc::channel(INCOMING_STREAM_QUEUE);
        let order = Arc::new(StreamOrder::new());
        let states = Arc::new(ChannelPeerStates::new());
        let (established_tx, established_rx) = oneshot::channel();
        let (closed_tx, closed_rx) = watch::channel(false);

        let handler = ServerHandlerImpl {
            authorized_keys: self.config.authorized_client_keys.clone(),
            incoming: incoming_tx,
            established: Some(established_tx),
            authenticated: None,
            order: Arc::clone(&order),
            states: Arc::clone(&states),
        };
        let ssh_config = Arc::new(self.config.ssh_config());
        let running = tokio::time::timeout_at(
            deadline,
            russh::server::run_stream(ssh_config, connection, handler),
        )
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
        let states_for_task = Arc::clone(&states);
        tokio::spawn(async move {
            let _ = running.await;
            // Session end closes every channel in both directions.
            states_for_task.close_all();
            let _ = closed_tx.send(true);
        });

        match tokio::time::timeout_at(deadline, established_rx).await {
            Ok(Ok((handle, peer))) => Ok(TransportSession::new(
                SessionHandle::Server(handle),
                incoming_rx,
                Some(closed_rx),
                closer.take(),
                peer,
                order,
                states,
            )),
            Ok(Err(_)) => Err(TransportError::HandshakeFailed),
            Err(_) => Err(TransportError::HandshakeTimeout),
        }
    }
}

struct ServerHandlerImpl {
    authorized_keys: Vec<PublicKey>,
    incoming: mpsc::Sender<TransportStream>,
    established: Option<oneshot::Sender<(russh::server::Handle, AuthenticatedPeer)>>,
    authenticated: Option<PublicKey>,
    order: Arc<StreamOrder>,
    states: Arc<ChannelPeerStates>,
}

impl ServerHandlerImpl {
    fn is_authorized(&self, public_key: &PublicKey) -> bool {
        self.authorized_keys.iter().any(|key| key == public_key)
    }
}

impl Drop for ServerHandlerImpl {
    fn drop(&mut self) {
        self.states.close_all();
    }
}

impl ServerHandler for ServerHandlerImpl {
    type Error = TransportError;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if user == AUTH_USER && self.is_authorized(public_key) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if user == AUTH_USER && self.is_authorized(public_key) {
            self.authenticated = Some(public_key.clone());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_succeeded(&mut self, session: &mut ServerSession) -> Result<(), Self::Error> {
        if let Some(established) = self.established.take() {
            let Some(key) = self.authenticated.as_ref() else {
                return Err(TransportError::AuthenticationRejected);
            };
            let peer = AuthenticatedPeer::from_public_key(key)?;
            let _ = established.send((session.handle(), peer));
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<ServerMsg>,
        _session: &mut ServerSession,
    ) -> Result<bool, Self::Error> {
        // Never await on the bounded queue inside the SSH callback: a full
        // queue would stall the session event loop and all existing streams.
        // Reject the excess channel instead so the opener gets
        // CHANNEL_OPEN_FAILURE and the session keeps running.
        let open_seq = self.order.register_peer_channel(channel.id());
        match self.incoming.try_send(TransportStream::from_server(
            channel,
            Some(open_seq),
            Arc::clone(&self.states),
        )) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    async fn data(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.order.on_data(channel, data.len());
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.states.record_eof(channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.states.record_close(channel);
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: russh::ChannelId,
        signal: Sig,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        // SSH-client side (entry) sends the reserved custom signal after its
        // EOF and before CHANNEL_CLOSE; early/wrong values are ignored.
        if matches!(
            signal,
            Sig::Custom(ref name) if name == crate::session::TCP_COMPLETION_SIGNAL
        ) {
            self.states.record_completion(channel);
        }
        Ok(())
    }
}
