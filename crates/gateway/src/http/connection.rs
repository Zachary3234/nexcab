//! Gateway connection serving and response tracking over Hyper.

use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use super::body::BoxBody;
use super::framing::ResponseWireObserver;
use super::preflight::PreflightRead;
use super::response::{ResponseTrailerWriter, guard_informational};
use super::trailer::StripTrailerHeaderWriter;
use super::types::{
    ErrorPhase, PreflightError, PreflightOptions, PreflightShared, ResponseOutputMeta,
    ResponseTrailerCapture, StopGate, WireMeta,
};

type BoxHandler = Arc<
    dyn Fn(
            Request<Incoming>,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Response<BoxBody>, std::convert::Infallible>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

struct TrackingInner<W> {
    raw: W,
    observer: ResponseWireObserver,
    pending_completed: usize,
    shared: Arc<PreflightShared>,
}

struct TrackingWriter<W> {
    inner: Arc<Mutex<TrackingInner<W>>>,
}

impl<W> Clone for TrackingWriter<W> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<W: AsyncWrite + Unpin> TrackingWriter<W> {
    fn new(raw: W, shared: Arc<PreflightShared>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TrackingInner {
                raw,
                observer: ResponseWireObserver::new(Arc::clone(&shared)),
                pending_completed: 0,
                shared,
            })),
        }
    }

    fn mark_write_failed(inner: &mut TrackingInner<W>) {
        inner
            .shared
            .client_write_failed
            .store(true, Ordering::SeqCst);
        inner
            .shared
            .suppress_error_response
            .store(true, Ordering::SeqCst);
        inner.shared.wake_response_waiter();
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for TrackingWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut inner = self.inner.lock().expect("tracking writer lock");
        let result = Pin::new(&mut inner.raw).poll_write(cx, buf);
        match result {
            Poll::Ready(Ok(count)) => {
                if count > 0 {
                    let completed = inner.observer.feed(&buf[..count]);
                    if inner.observer.is_failed() {
                        TrackingWriter::mark_write_failed(&mut inner);
                        return Poll::Ready(Err(io::Error::other(
                            "response wire framing could not be confirmed",
                        )));
                    }
                    inner.pending_completed += completed;
                }
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(error)) => {
                TrackingWriter::mark_write_failed(&mut inner);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.inner.lock().expect("tracking writer lock");
        let result = Pin::new(&mut inner.raw).poll_flush(cx);
        match result {
            Poll::Ready(Ok(())) => {
                if inner.pending_completed > 0 {
                    inner
                        .shared
                        .flushed_complete_responses
                        .fetch_add(inner.pending_completed, Ordering::SeqCst);
                    inner.pending_completed = 0;
                    inner.shared.wake_response_waiter();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                TrackingWriter::mark_write_failed(&mut inner);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection driver decides when to shut down the shared write
        // half; Hyper's connection shutdown must not close the socket before
        // the deferred local error response can be written.
        Poll::Ready(Ok(()))
    }
}

async fn write_error_to_shared<W: AsyncWrite + Unpin>(
    writer: &TrackingWriter<W>,
    error: &PreflightError,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        error.status,
        error.reason,
        error.body.len()
    );
    let bytes = [head.into_bytes(), error.body.as_bytes().to_vec()].concat();
    let mut position = 0usize;
    while position < bytes.len() {
        std::future::poll_fn(|cx| {
            let mut inner = writer.inner.lock().expect("tracking writer lock");
            match Pin::new(&mut inner.raw).poll_write(cx, &bytes[position..]) {
                Poll::Ready(Ok(count)) if count > 0 => {
                    position += count;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Ok(_)) => Poll::Ready(Err(io::Error::other("zero-length write"))),
                Poll::Ready(Err(error)) => {
                    TrackingWriter::mark_write_failed(&mut inner);
                    Poll::Ready(Err(error))
                }
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
    }
    std::future::poll_fn(|cx| {
        let mut inner = writer.inner.lock().expect("tracking writer lock");
        Pin::new(&mut inner.raw).poll_flush(cx)
    })
    .await
}

async fn shutdown_shared<W: AsyncWrite + Unpin>(writer: &TrackingWriter<W>) {
    let _ = std::future::poll_fn(|cx| {
        let mut inner = writer.inner.lock().expect("tracking writer lock");
        Pin::new(&mut inner.raw).poll_shutdown(cx)
    })
    .await;
}

/// Serves one production gateway client connection with Hyper while preserving
/// the gateway request/response contract limits and stop observation.
pub async fn serve_connection<S, F, Fut>(
    stream: S,
    handler: F,
    options: PreflightOptions,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<BoxBody>, std::convert::Infallible>>
        + Send
        + 'static,
{
    let shared = PreflightShared::new();
    let stop_gate = StopGate::new();
    let (raw_reader, raw_writer) = tokio::io::split(stream);
    let preflight = PreflightRead::new(
        raw_reader,
        options.clone(),
        Arc::clone(&shared),
        Some(Arc::clone(&stop_gate)),
    );
    let writer = TrackingWriter::new(
        ResponseTrailerWriter::new(
            StripTrailerHeaderWriter::new(raw_writer),
            Arc::clone(&shared),
        ),
        Arc::clone(&shared),
    );
    let shared_for_service = Arc::clone(&shared);
    let handler: BoxHandler = Arc::new(move |request| Box::pin(handler(request)));
    let service = service_fn(move |mut request: Request<Incoming>| {
        let handler = Arc::clone(&handler);
        let shared = Arc::clone(&shared_for_service);
        async move {
            if let Some(meta) = shared
                .request_meta
                .lock()
                .expect("request meta lock")
                .pop_front()
            {
                request.extensions_mut().insert(meta);
            }
            let is_head = request.method() == hyper::Method::HEAD;
            let mut response = (handler)(request).await?;
            response = guard_informational(response);
            if response
                .extensions()
                .get::<crate::ws::WsUpgradeCommitted>()
                .is_some()
            {
                // The handler committed a WebSocket `101`: switch this
                // connection's IO stack to transparent tunnel mode before
                // Hyper writes the head, so the relayed bytes are neither
                // head-validated nor response-observed.
                shared.note_upgraded();
            }
            let status = response.status();
            let raw_trailers = response
                .extensions_mut()
                .remove::<ResponseTrailerCapture>()
                .map(|capture| capture.0)
                .unwrap_or_else(|| Arc::new(Mutex::new(Vec::new())));
            shared
                .wire_meta
                .lock()
                .expect("wire meta lock")
                .push_back(WireMeta {
                    is_head,
                    status: status.as_u16(),
                });
            shared
                .response_output_meta
                .lock()
                .expect("response output meta lock")
                .push_back(ResponseOutputMeta {
                    is_head,
                    status: status.as_u16(),
                    raw_trailers,
                });
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.max_headers(options.max_headers);
    builder.max_header_size(options.max_header_size);
    builder.auto_date_header(false);
    builder.title_case_headers(true);
    if let Some(max_buf_size) = options.max_buf_size {
        builder.max_buf_size(max_buf_size);
    }
    let joined = tokio::io::join(preflight, writer.clone());
    // `with_upgrades()` hands the connection IO to a committed upgrade via
    // `hyper::upgrade::OnUpgrade`; the plain `Connection` future would only
    // mark a pending upgrade manual and drop the IO.
    let mut connection = Box::pin(
        builder
            .serve_connection(TokioIo::new(joined), service)
            .with_upgrades(),
    );
    let mut stop_enabled = true;
    if *stop.borrow() {
        stop_gate.stop();
        connection.as_mut().graceful_shutdown();
        stop_enabled = false;
    }
    let hyper_result: Result<(), hyper::Error> = loop {
        tokio::select! {
            biased;
            result = connection.as_mut() => break result,
            changed = stop.changed(), if stop_enabled => {
                match changed {
                    Ok(()) => {
                        if *stop.borrow() {
                            stop_gate.stop();
                            connection.as_mut().graceful_shutdown();
                            stop_enabled = false;
                        }
                    }
                    Err(_) => stop_enabled = false,
                }
            }
        }
    };
    drop(connection);
    if shared.is_upgraded() {
        // The committed `101` handed the connection IO to the WebSocket
        // relay task through Hyper's upgrade handoff. This task must not
        // write a deferred error response or shut down the shared write
        // half: after a committed `101` only WebSocket bytes travel on this
        // connection, and the relay owns the IO until it ends.
        return Ok(());
    }
    let error = shared.error.lock().expect("preflight error lock").clone();
    let hyper_result_error = hyper_result.is_err();
    let injected = shared.preflight_error_injected.load(Ordering::SeqCst);
    let mut suppressed = shared.suppress_error_response.load(Ordering::SeqCst)
        || shared.client_write_failed.load(Ordering::SeqCst)
        || shared.wire_framing_failed.load(Ordering::SeqCst);
    if error.is_some() && hyper_result_error && !injected {
        suppressed = true;
    }
    if error
        .as_ref()
        .is_some_and(|error| error.phase == ErrorPhase::Body)
    {
        suppressed = true;
    }
    if let (Some(error), false) = (&error, suppressed) {
        let _ = write_error_to_shared(&writer, error).await;
    }
    shutdown_shared(&writer).await;
    Ok(())
}
