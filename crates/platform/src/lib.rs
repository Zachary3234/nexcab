//! Platform adaptation.
//!
//! Platform IPC and paths, covering Linux and Windows differences,
//! including local channels such as UDS and named pipes.

pub mod ipc;
pub mod paths;

pub use ipc::{AdminEndpoint, IpcError, IpcListener, IpcStream};
pub use paths::{DirectoryPolicy, HomeError, HomeLayout, ensure_directory, resolve_home_path};
