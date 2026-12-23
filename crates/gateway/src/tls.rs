//! Upstream transport for plain and `https://` service upstreams.
//!
//! Frozen ruling (P5 contract group C): the gateway trusts the operating
//! system trust store only and provides no in-software CA configuration.
//! Certificate identity follows the registered authority: DNS names use SNI
//! and DNS SAN verification, IP literals use IP SAN verification and never
//! send SNI. ALPN offers the standard IANA HTTP/1.1 protocol identifier
//! `http/1.1` (RFC 7301 section 6) only; a negotiated `h2`, the non-standard
//! `h1` token or any other unknown protocol fails the dial. No ALPN
//! negotiation falls back to HTTP/1.1 (both sides speak HTTP/1.1 over TCP).
//! There is no plaintext downgrade, no redirect following and no skipped
//! verification. DNS resolution, trust-root loading and the TLS handshake
//! share the caller's single absolute connect deadline; this module applies
//! no timeout of its own so the shared deadline is never reset.
//!
//! ## Trust boundary (P0-3 ruling interpretation)
//!
//! The contract mandates OS trust and forbids in-software CA profiles. The
//! gateway therefore uses `rustls-native-certs` unchanged, including its
//! documented environment-variable semantics: when `SSL_CERT_FILE` and/or
//! `SSL_CERT_DIR` are set, the library reads the trust material from those
//! locations instead of the platform-native store (Linux, macOS and Windows
//! alike). This is the OS-conventional trust override mechanism the library
//! ships with; the gateway adds no configuration surface of its own and
//! never mutates these variables at runtime. An operator who controls the
//! daemon's environment therefore controls the effective trust source, which
//! is the same exposure the OS convention carries elsewhere; the software
//! neither widens nor hides it. Trust roots are loaded per dial on the
//! bounded [`crate::trust::TrustLoader`] pool, so an operating system trust
//! change is observed by the next connection and a store without usable
//! roots makes the dial invalid (fail closed, never fall back).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{IpAddr as PkiIpAddr, ServerName};
use rustls::{ClientConfig, RootCertStore};
use rustls_native_certs::{ErrorKind, load_native_certs};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout_at;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::trust::{TrustLoader, deadline_exceeded_error};

/// Upstream stream after one connect attempt.
///
/// The TLS variant carries the tokio-rustls session (~1.1 KiB). This enum is
/// a transient per-request transport handle: it is created once per upstream
/// dial, moved once into the validated HTTP client, and dropped. Boxing the
/// large variant would add a per-connection heap allocation plus deref
/// indirection in the AsyncRead/AsyncWrite impls for a handle that lives a
/// single request, so the variant size is intentionally kept.
#[allow(clippy::large_enum_variant)]
pub(crate) enum UpstreamStream {
    /// Plain-HTTP upstream over TCP.
    Plain(TcpStream),
    /// HTTPS upstream over a TLS session on TCP.
    Tls(TlsStream<TcpStream>),
}

impl std::fmt::Debug for UpstreamStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamStream::Plain(_) => formatter.write_str("UpstreamStream::Plain"),
            UpstreamStream::Tls(_) => formatter.write_str("UpstreamStream::Tls"),
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            UpstreamStream::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            UpstreamStream::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => Pin::new(stream).poll_flush(cx),
            UpstreamStream::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            UpstreamStream::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Connects one plain-HTTP upstream: DNS resolution plus TCP connect.
///
/// The caller owns the connect deadline. Plain paths never enter the trust
/// loader.
pub(crate) async fn connect_plain_upstream(host: &str, port: u16) -> io::Result<UpstreamStream> {
    let stream = tcp_connect_upstream(host, port).await?;
    Ok(UpstreamStream::Plain(stream))
}

/// Connects one HTTPS upstream: DNS resolution, a fresh OS trust snapshot
/// from `loader`, and the TLS handshake with registered-authority identity
/// and ALPN `http/1.1` only.
///
/// `deadline` is the caller's single monotonic absolute connect deadline; it
/// covers queue waiting, trust loading, DNS, TCP and the handshake and is
/// never reset. A handshake, certificate, ALPN or trust failure is returned
/// as an error and never retried as plaintext.
pub async fn connect_https_upstream(
    host: &str,
    port: u16,
    loader: &TrustLoader,
    deadline: Instant,
) -> io::Result<TlsStream<TcpStream>> {
    // DNS + TCP under the shared deadline.
    let stream =
        match timeout_at(as_tokio_instant(deadline), tcp_connect_upstream(host, port)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(deadline_exceeded_error("upstream connection timed out")),
        };
    // Fresh trust snapshot for this dial, on the bounded blocking pool.
    let config = loader.load_client_config(deadline).await?;
    let server_name = match host.parse::<IpAddr>() {
        Ok(address) => ServerName::IpAddress(PkiIpAddr::from(address)),
        Err(_) => ServerName::try_from(host.to_owned())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
    };
    let connector = TlsConnector::from(config);
    let tls = match timeout_at(
        as_tokio_instant(deadline),
        connector.connect(server_name, stream),
    )
    .await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(deadline_exceeded_error("upstream connection timed out")),
    };
    // The handshake completed; the original deadline still governs the
    // result: a late completion is not a success.
    if Instant::now() >= deadline {
        return Err(deadline_exceeded_error("upstream connection timed out"));
    }
    // ALPN: only the standard `http/1.1` is offered and accepted. A
    // negotiated `h2`, the non-standard `h1` or any other unknown protocol
    // fails the dial; no negotiation falls back to HTTP/1.1.
    if !alpn_is_http1(tls.get_ref().1.alpn_protocol()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "upstream negotiated unsupported ALPN {:?}",
                tls.get_ref().1.alpn_protocol()
            ),
        ));
    }
    Ok(tls)
}

/// DNS resolution plus TCP connect shared by both upstream schemes.
pub(crate) async fn tcp_connect_upstream(host: &str, port: u16) -> io::Result<TcpStream> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return TcpStream::connect(SocketAddr::new(address, port)).await;
    }
    let mut addresses = tokio::net::lookup_host((host, port)).await?;
    let mut last_error = None;
    let mut attempted = false;
    for address in addresses.by_ref() {
        attempted = true;
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    if !attempted {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "upstream host resolved to no addresses",
        ));
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("upstream connection failed")))
}

/// Loads the operating system trust store into a fresh TLS client config.
///
/// Failure classification by `rustls-native-certs` error category (fail
/// closed, no fallback to any older trust material because none is cached):
///
/// - trust source read errors (`ErrorKind::Io`/`ErrorKind::Os`, for
///   example an unreadable `SSL_CERT_FILE`): the dial fails;
/// - individual malformed PEM sections (`ErrorKind::Pem`): skipped exactly
///   like the library does when parsing the bundle, and the dial proceeds
///   with the remaining usable roots as long as at least one certificate
///   was loaded;
/// - no certificates found at all (which also covers a bundle whose every
///   section is malformed): the dial fails;
/// - certificates found but none parsable into roots: the dial fails.
///
/// A single malformed PEM section in an otherwise healthy system store
/// therefore does not disable all HTTPS dials, while any genuine trust
/// source read failure does; the choice follows the library's documented
/// per-section skip semantics.
///
/// Every failure is a generic error: no certificate path, content, SNI or
/// internal CA detail is leaked. The config offers the standard `http/1.1`
/// ALPN protocol only and pins the AWS-LC provider so the crypto choice is
/// deterministic and documented.
pub(crate) fn load_os_trust_client_config() -> io::Result<Arc<ClientConfig>> {
    let native = load_native_certs();
    let mut source_failures = 0usize;
    for error in &native.errors {
        match &error.kind {
            // A malformed individual PEM section: the library already
            // skipped it while parsing; keep the remaining usable roots.
            ErrorKind::Pem(_) => {}
            // Any other category (Io/Os) is a trust source read failure.
            _ => source_failures += 1,
        }
    }
    if source_failures > 0 {
        return Err(io::Error::other(format!(
            "operating system trust source failed to load ({} load error(s))",
            source_failures
        )));
    }
    if native.certs.is_empty() {
        return Err(io::Error::other(
            "operating system trust store contains no certificates",
        ));
    }
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        return Err(io::Error::other("no parsable operating system trust roots"));
    }
    // The workspace already ships the aws-lc-rs provider through `russh`;
    // the gateway uses the same provider explicitly instead of the process
    // default so the crypto choice is deterministic and documented.
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| io::Error::other(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Offer the standard HTTP/1.1 ALPN protocol; the gateway never speaks
    // HTTP/2 upstream.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Converts the caller's std monotonic deadline into the tokio timer clock.
///
/// The deadline stays a single std `Instant` created once by the caller; this
/// conversion only feeds the tokio timers, so the deadline is never reset or
/// re-based.
fn as_tokio_instant(deadline: Instant) -> tokio::time::Instant {
    tokio::time::Instant::from_std(deadline)
}

/// Accepts only the standard HTTP/1.1 ALPN protocol identifier (IANA
/// registry / RFC 7301 section 6) or no negotiation at all (both sides fall
/// back to HTTP/1.1 over TCP). The non-standard `h1` token, `h2` and any
/// other negotiated protocol fail the dial and are never retried as
/// plaintext.
fn alpn_is_http1(protocol: Option<&[u8]>) -> bool {
    matches!(protocol, None | Some(b"http/1.1"))
}

#[cfg(test)]
mod tests {
    use super::alpn_is_http1;

    #[test]
    fn alpn_accepts_standard_http1_and_no_negotiation_only() {
        // The standard IANA identifier is accepted.
        assert!(alpn_is_http1(Some(b"http/1.1")));
        // No negotiation means both sides speak HTTP/1.1 over TCP.
        assert!(alpn_is_http1(None));
        // HTTP/2, the non-standard `h1` token, an empty protocol and any
        // other unknown protocol fail the dial.
        assert!(!alpn_is_http1(Some(b"h2")));
        assert!(!alpn_is_http1(Some(b"h2-14")));
        assert!(!alpn_is_http1(Some(b"h1")));
        assert!(!alpn_is_http1(Some(b"")));
        assert!(!alpn_is_http1(Some(b"http/1.0")));
        assert!(!alpn_is_http1(Some(b"http/2")));
    }
}
