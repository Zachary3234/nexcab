//! Daemon library: module assembly and local administration.
//!
//! The `nexcabd` binary is the only resident process; the library exposes local
//! administration pieces for integration tests and later tasks.

pub mod admin;
pub mod app;
mod atomic_file;
pub mod config;
pub mod directory_store;
pub mod directory_sync;
pub mod enrollment;
pub mod gateway;
pub mod health;
pub mod identity;
pub mod invoke;
pub mod logging;
pub mod node;
pub mod peer;
pub mod runtime;
pub mod services;
pub mod session;
pub mod shutdown_stream;
pub mod storage;
