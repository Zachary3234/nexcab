//! Minimal append-only daemon log with private-key redaction.
//!
//! Log records are single lines of the form `<unix-seconds> <LEVEL> <message>`.
//! Any PEM block (`-----BEGIN ...-----` through the matching `-----END ...-----`)
//! is replaced with `[redacted]` before a message is written, and embedded line
//! breaks are collapsed so one record stays on one line. Callers still log node
//! ids or fingerprints only; the redaction filter is a defense-in-depth guard.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Replacement written in place of a PEM block.
pub const REDACTED_PLACEHOLDER: &str = "[redacted]";

const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_END: &str = "-----END ";
const PEM_END_SUFFIX: &str = "-----";
const PEM_END_PREFIX_LEN: usize = PEM_END.len();

/// Failures while opening or writing the daemon log.
#[derive(Debug)]
pub enum LogError {
    /// Filesystem operation failed.
    Io(io::Error),
    /// The configured log path exists but is not a regular file.
    NotAFile(PathBuf),
}

impl fmt::Display for LogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "log I/O error: {error}"),
            Self::NotAFile(path) => write!(
                formatter,
                "log path is not a regular file: {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for LogError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::NotAFile(_) => None,
        }
    }
}

impl From<io::Error> for LogError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Append-only daemon log file.
#[derive(Debug)]
pub struct Logger {
    file: File,
    path: PathBuf,
}

impl Logger {
    /// Opens or creates the log file in append mode.
    pub fn open(path: &Path) -> Result<Self, LogError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(LogError::NotAFile(path.to_path_buf()));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(LogError::Io(error)),
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(LogError::Io)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    /// Returns the file path of this log.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes one sanitized log record.
    pub fn log(&mut self, level: &str, message: &str) -> Result<(), LogError> {
        let sanitized = sanitize_log_message(message);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        writeln!(self.file, "{timestamp} {level} {sanitized}").map_err(LogError::Io)
    }

    /// Writes an informational record.
    pub fn info(&mut self, message: &str) -> Result<(), LogError> {
        self.log("INFO", message)
    }

    /// Writes a warning record.
    pub fn warn(&mut self, message: &str) -> Result<(), LogError> {
        self.log("WARN", message)
    }

    /// Writes an error record.
    pub fn error(&mut self, message: &str) -> Result<(), LogError> {
        self.log("ERROR", message)
    }

    /// Flushes buffered log data.
    pub fn flush(&mut self) -> Result<(), LogError> {
        self.file.flush().map_err(LogError::Io)
    }

    /// Flushes and syncs the log file, then closes it.
    pub fn close(mut self) -> Result<(), LogError> {
        self.file.flush().map_err(LogError::Io)?;
        self.file.sync_all().map_err(LogError::Io)
    }
}

/// Replaces every PEM block in `message` with [`REDACTED_PLACEHOLDER`].
pub fn redact_secrets(message: &str) -> String {
    let mut output = String::with_capacity(message.len());
    let mut remainder = message;
    loop {
        let Some(begin) = remainder.find(PEM_BEGIN) else {
            output.push_str(remainder);
            break;
        };
        output.push_str(&remainder[..begin]);
        let after_begin = &remainder[begin..];
        let Some(relative_end) = after_begin.find(PEM_END) else {
            output.push_str(REDACTED_PLACEHOLDER);
            break;
        };
        let after_end = &after_begin[relative_end..];
        let Some(end_marker) = after_end[PEM_END_PREFIX_LEN..].find(PEM_END_SUFFIX) else {
            output.push_str(REDACTED_PLACEHOLDER);
            break;
        };
        let end_index =
            begin + relative_end + PEM_END_PREFIX_LEN + end_marker + PEM_END_SUFFIX.len();
        output.push_str(REDACTED_PLACEHOLDER);
        remainder = &remainder[end_index..];
    }
    output
}

/// Redacts PEM blocks and collapses line breaks so one record stays on one line.
pub fn sanitize_log_message(message: &str) -> String {
    let redacted = redact_secrets(message);
    let mut sanitized = String::with_capacity(redacted.len());
    for character in redacted.chars() {
        match character {
            '\n' | '\r' => sanitized.push(' '),
            other => sanitized.push(other),
        }
    }
    sanitized
}
