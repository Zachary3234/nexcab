//! Boxed response body helpers for the gateway protocol layer.

use std::io;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;

/// Boxed response body used by the production gateway Hyper handlers.
pub type BoxBody = UnsyncBoxBody<Bytes, io::Error>;

/// Wraps a Hyper incoming body as the gateway response body.
pub fn incoming_body(body: Incoming) -> BoxBody {
    body.map_err(io::Error::other).boxed_unsync()
}

/// Empty boxed response body.
pub fn empty_body() -> BoxBody {
    fn never(error: std::convert::Infallible) -> io::Error {
        match error {}
    }
    Empty::<Bytes>::new().map_err(never).boxed_unsync()
}

/// Fixed-content boxed response body.
pub fn full_body(data: impl Into<Bytes>) -> BoxBody {
    fn never(error: std::convert::Infallible) -> io::Error {
        match error {}
    }
    Full::new(data.into()).map_err(never).boxed_unsync()
}
