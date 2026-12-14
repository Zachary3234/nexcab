//! nexcabd daemon entry point.
//!
//! The only resident process: holds node state, runs network services,
//! and handles module assembly and local administration.
//! This task only prints the program name and version; business logic comes in later tasks.

fn main() {
    println!("nexcabd {}", env!("CARGO_PKG_VERSION"));
}
