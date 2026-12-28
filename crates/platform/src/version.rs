//! Product version display shared by both executables and daemon status.
//!
//! The build script derives the channel-aware version string once and exposes
//! it as a compile-time constant so `--version` and `status.software_version`
//! cannot diverge.

/// Channel-aware product version displayed by both executables and status.
pub const SOFTWARE_VERSION: &str = env!("NEXCAB_SOFTWARE_VERSION");

/// Renders one executable's exact `--version` line.
pub fn version_line(bin: &str) -> String {
    format!("{bin} {SOFTWARE_VERSION}")
}

#[cfg(test)]
mod tests {
    use super::{SOFTWARE_VERSION, version_line};

    #[test]
    fn version_line_uses_the_shared_constant() {
        assert_eq!(version_line("nexcab"), format!("nexcab {SOFTWARE_VERSION}"));
        assert_eq!(
            version_line("nexcabd"),
            format!("nexcabd {SOFTWARE_VERSION}")
        );
    }
}
