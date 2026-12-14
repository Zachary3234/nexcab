//! Platform adaptation.
//!
//! Platform IPC and paths, covering Linux and Windows differences,
//! including local channels such as UDS and named pipes.

pub mod ipc;

pub use ipc::{AdminEndpoint, IpcError, IpcListener, IpcStream};
