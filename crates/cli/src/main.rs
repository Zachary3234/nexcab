//! nexcab command-line entry point.
//!
//! Started on demand; invokes the daemon via the local admin interface and
//! handles command parsing and presentation.
//! This task only prints the program name and version; business logic comes in later tasks.

fn main() {
    println!("nexcab {}", env!("CARGO_PKG_VERSION"));
}
