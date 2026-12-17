//! Hyper-based request preflight, response framing observation, and upstream
//! response validation used by the production gateway connection layer.

mod body;
mod client;
mod connection;
mod framing;
mod preflight;
mod request;
mod response;
mod trailer;
mod types;

pub use body::{BoxBody, empty_body, full_body, incoming_body};
pub use client::{ValidatedHttpClient, http_client_validated};
pub use connection::serve_connection;
#[allow(unused_imports)]
pub use framing::ResponseFramingRead;
#[allow(unused_imports)]
pub use preflight::PreflightRead;
#[allow(unused_imports)]
pub use trailer::StripTrailerHeaderWriter;
#[allow(unused_imports)]
pub use types::{
    ErrorPhase, MAX_CHUNK_LINE_BYTES, MAX_CHUNK_TRAILER_BYTES, MAX_HEADER_COUNT,
    MAX_HEADER_LINE_BYTES, MAX_REQUEST_HEAD_BYTES, MAX_RESPONSE_HEAD_BYTES, PreflightError,
    PreflightShared, StopGate, TrailerCapture,
};
pub use types::{Http10ChunkedPolicy, PreflightOptions, RequestMeta, ResponseTrailerCapture};
