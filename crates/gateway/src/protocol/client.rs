//! Validated Hyper HTTP client for upstream gateway connections.

use std::sync::{Arc, Mutex};

use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use super::body::BoxBody;
use super::framing::ResponseFramingRead;
use super::request::RequestTrailerWriter;
use super::types::{MAX_HEADER_COUNT, MAX_RESPONSE_HEAD_BYTES, TrailerCapture};

/// HTTP client connection with upstream response framing validation.
pub struct ValidatedHttpClient {
    /// Hyper request sender.
    pub sender: hyper::client::conn::http1::SendRequest<BoxBody>,
    /// Connection driver task.
    pub task: tokio::task::JoinHandle<Result<(), hyper::Error>>,
    /// Latest upstream response trailer capture slot.
    pub response_trailers: Arc<Mutex<Option<TrailerCapture>>>,
}

/// Runs a Hyper HTTP/1 client over an upstream stream whose response wire
/// bytes are validated by [`ResponseFramingRead`].
pub async fn http_client_validated<S>(
    stream: S,
    raw_trailers: Option<TrailerCapture>,
) -> Result<ValidatedHttpClient, hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_headers(MAX_HEADER_COUNT);
    builder.max_header_size(MAX_RESPONSE_HEAD_BYTES);
    builder.title_case_headers(true);
    let response_trailers: Arc<Mutex<Option<TrailerCapture>>> = Arc::new(Mutex::new(None));
    let (sender, connection) = builder
        .handshake(TokioIo::new(tokio::io::join(
            ResponseFramingRead::with_trailer_slot(reader, Some(Arc::clone(&response_trailers))),
            RequestTrailerWriter::new(writer, raw_trailers),
        )))
        .await?;
    let task = tokio::spawn(connection);
    Ok(ValidatedHttpClient {
        sender,
        task,
        response_trailers,
    })
}
