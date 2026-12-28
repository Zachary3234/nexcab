//! Append-only daemon log with private-key redaction and size-based rotation.
//!
//! Log records are single lines of the form `<unix-seconds> <LEVEL> <message>`.
//! Any PEM block (`-----BEGIN ...-----` through the matching `-----END ...-----`)
//! is replaced with `[redacted]` before a message is written, and embedded line
//! breaks are collapsed so one record stays on one line. Callers must still
//! select safe fields before logging.
//!
//! ## Rotation policy
//!
//! - [`MAX_LOG_FILE_SIZE`] sets a 1 MiB rotation threshold per file.
//! - At most [`MAX_ROTATED_FILES`] rotated history files are kept, named
//!   `<log>.1` (newest) through `<log>.3` (oldest), so total disk usage stays
//!   around 4 MiB during normal rotation.
//! - [`MAX_LOG_RECORD_BYTES`] covers the sanitized message and any truncation
//!   marker. The timestamp, level, separators and newline are added afterward.
//! - If adding a complete line would exceed the threshold, the logger
//!   attempts to rotate before writing (`.3` removed, `.2` -> `.3`,
//!   `.1` -> `.2`, current -> `.1`, then a fresh current file is created with
//!   owner-only permissions on Unix).
//! - After a rotation error, the logger tries to keep appending and may
//!   exceed the threshold. If no file can be opened or the write fails,
//!   [`Logger::log`] returns an error.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Replacement written in place of a PEM block.
pub const REDACTED_PLACEHOLDER: &str = "[redacted]";
/// Per-file rotation threshold in bytes (1 MiB).
pub const MAX_LOG_FILE_SIZE: u64 = 1_048_576;
/// Number of rotated history files kept (`<log>.1` .. `<log>.3`).
pub const MAX_ROTATED_FILES: u32 = 3;
/// Maximum size of one sanitized log message in bytes (8 KiB).
pub const MAX_LOG_RECORD_BYTES: usize = 8_192;
/// Marker included in the byte budget of a truncated message.
pub const TRUNCATED_MARKER: &str = "[truncated]";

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

/// Append-only daemon log file with size-based rotation.
///
/// Writing requires mutable access. Serialize writes to a shared logger
/// with a mutex or give a single thread ownership of the writer.
#[derive(Debug)]
pub struct Logger {
    file: Option<File>,
    path: PathBuf,
    size: u64,
    last_rotation_error: Option<String>,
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
        let file = open_append_private(path).map_err(LogError::Io)?;
        let size = file.metadata().map_err(LogError::Io)?.len();
        Ok(Self {
            file: Some(file),
            path: path.to_path_buf(),
            size,
            last_rotation_error: None,
        })
    }

    /// Returns the file path of this log.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the current log file size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the last rotation error message, if any rotation failed.
    ///
    /// A successful rotation clears this error. Write errors are reported
    /// separately by [`Logger::log`].
    pub fn last_rotation_error(&self) -> Option<&str> {
        self.last_rotation_error.as_deref()
    }

    /// Writes one sanitized log record.
    pub fn log(&mut self, level: &str, message: &str) -> Result<(), LogError> {
        let sanitized = truncate_record(&sanitize_log_message(message));
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let mut line = format!("{timestamp} {level} {sanitized}");
        line.push('\n');
        if self.size + line.len() as u64 > MAX_LOG_FILE_SIZE {
            self.rotate();
        }
        let Some(file) = self.file.as_mut() else {
            return Err(LogError::Io(io::Error::other(
                "log file is not writable after a rotation failure",
            )));
        };
        if let Err(error) = file.write_all(line.as_bytes()) {
            // An append can make partial progress before returning an error.
            if let Ok(metadata) = file.metadata() {
                self.size = metadata.len();
            }
            return Err(LogError::Io(error));
        }
        self.size += line.len() as u64;
        Ok(())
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
        if let Some(file) = self.file.as_mut() {
            file.flush().map_err(LogError::Io)?;
        }
        Ok(())
    }

    /// Flushes and syncs the log file, then closes it.
    pub fn close(mut self) -> Result<(), LogError> {
        if let Some(mut file) = self.file.take() {
            file.flush().map_err(LogError::Io)?;
            file.sync_all().map_err(LogError::Io)?;
        }
        Ok(())
    }

    /// Rotates the current file, keeping at most [`MAX_ROTATED_FILES`] history
    /// files. Record failures in [`Logger::last_rotation_error`] and try to
    /// reopen a file for the pending write.
    fn rotate(&mut self) {
        if let Some(mut file) = self.file.take() {
            let _ = file.flush();
        }
        let outcome = self.perform_rotation();
        match outcome {
            Ok(()) => {
                self.last_rotation_error = None;
            }
            Err(error) => {
                self.last_rotation_error = Some(format!(
                    "log rotation failed: {error}; continuing to append to the current file"
                ));
            }
        }
        // Restore a writable handle: prefer the current path (fresh file after
        // a successful rotation, or the unchanged file after a failed one);
        // try the newest history path if reopening the current file fails.
        match open_append_private(&self.path) {
            Ok(file) => {
                self.size = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
                self.file = Some(file);
            }
            Err(path_error) => match open_append_private(&self.rotated_path(1)) {
                Ok(file) => {
                    self.size = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
                    self.file = Some(file);
                    if self.last_rotation_error.is_none() {
                        self.last_rotation_error = Some(format!(
                            "log rotation failed: {path_error}; continuing to append to the \
                             rotated file"
                        ));
                    }
                }
                Err(_) => {
                    if self.last_rotation_error.is_none() {
                        self.last_rotation_error =
                            Some(format!("log rotation failed: {path_error}"));
                    }
                }
            },
        }
    }

    /// Performs the rename chain; the current file handle is already closed.
    fn perform_rotation(&mut self) -> io::Result<()> {
        let oldest = self.rotated_path(MAX_ROTATED_FILES);
        match fs::remove_file(&oldest) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        for index in (1..MAX_ROTATED_FILES).rev() {
            let source = self.rotated_path(index);
            let target = self.rotated_path(index + 1);
            match fs::rename(&source, &target) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        match fs::rename(&self.path, self.rotated_path(1)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Returns `<log>.<index>` for a rotated history file.
    fn rotated_path(&self, index: u32) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }
}

/// Opens a log file for appending with owner-only permissions on Unix.
fn open_append_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Enforce the mode explicitly regardless of umask and prior mode.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Truncates an over-long sanitized message to [`MAX_LOG_RECORD_BYTES`] and
/// appends [`TRUNCATED_MARKER`], keeping the result within the budget.
fn truncate_record(message: &str) -> String {
    if message.len() <= MAX_LOG_RECORD_BYTES {
        return message.to_owned();
    }
    let budget = MAX_LOG_RECORD_BYTES - TRUNCATED_MARKER.len() - 1;
    let mut end = budget.min(message.len());
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} {TRUNCATED_MARKER}", &message[..end])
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

#[cfg(test)]
mod tests {
    use super::{
        LogError, Logger, MAX_LOG_FILE_SIZE, MAX_LOG_RECORD_BYTES, MAX_ROTATED_FILES,
        REDACTED_PLACEHOLDER, TRUNCATED_MARKER, redact_secrets, sanitize_log_message,
    };
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "nexcab-logging-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn rotated(log: &std::path::Path, index: u32) -> std::path::PathBuf {
        log.with_file_name(format!(
            "{}.{index}",
            log.file_name().unwrap().to_string_lossy()
        ))
    }

    fn read_lines(path: &std::path::Path) -> Vec<String> {
        let file = File::open(path).expect("open file");
        BufReader::new(file)
            .lines()
            .map(|line| line.expect("read line"))
            .collect()
    }

    fn write_records(logger: &mut Logger, count: usize, message: &str) {
        for index in 0..count {
            logger
                .info(&format!("{message}-{index}"))
                .expect("write record");
        }
    }

    #[test]
    fn failed_append_refreshes_cached_file_size() {
        let dir = temp_dir("failed-append");
        let log = dir.join("nexcabd.log");
        let mut logger = Logger::open(&log).expect("open logger");
        assert_eq!(logger.size(), 0);

        // Seed the bytes that a partial append would have left behind.
        // A read-only handle forces a real write error without filling a disk.
        let prefix = b"partial record";
        std::fs::write(&log, prefix).expect("seed uncounted bytes");
        let mut read_only = File::open(&log).expect("open read-only handle");
        let expected_error = std::io::Write::write_all(&mut read_only, b"probe")
            .expect_err("read-only handle must reject writes");
        logger.file = Some(read_only);

        let error = logger.info("failed append").expect_err("append must fail");
        let cached_size = logger.size();
        drop(logger);
        let remaining = std::fs::read(&log).expect("read log after failure");
        std::fs::remove_dir_all(&dir).expect("remove temp dir");

        let LogError::Io(error) = error else {
            panic!("expected an I/O error, got {error}");
        };
        assert_eq!(error.kind(), expected_error.kind());
        assert_eq!(error.raw_os_error(), expected_error.raw_os_error());
        assert_eq!(remaining, prefix);
        assert_eq!(cached_size, prefix.len() as u64);
    }

    #[test]
    fn rotation_keeps_three_history_files_and_bounds_total_size() {
        let dir = temp_dir("bounded");
        let log = dir.join("nexcabd.log");
        let mut logger = Logger::open(&log).expect("open logger");
        // Each record is about 96 bytes; write past 4 MiB so all three
        // history slots fill and the oldest file is evicted repeatedly.
        let record = "x".repeat(64);
        write_records(&mut logger, (5 * MAX_LOG_FILE_SIZE as usize) / 40, &record);
        logger.flush().expect("flush");

        for index in 1..=MAX_ROTATED_FILES {
            let path = rotated(&log, index);
            assert!(path.exists(), "rotated file {} missing", path.display());
            let size = std::fs::metadata(&path).expect("rotated metadata").len();
            assert!(
                size <= MAX_LOG_FILE_SIZE,
                "rotated file {} too large",
                path.display()
            );
        }
        let current_size = std::fs::metadata(&log).expect("metadata").len();
        assert!(current_size <= MAX_LOG_FILE_SIZE, "current file too large");
        assert!(
            !rotated(&log, MAX_ROTATED_FILES + 1).exists(),
            "history beyond the cap was kept"
        );
        let total: u64 = [log.clone()]
            .into_iter()
            .chain((1..=MAX_ROTATED_FILES).map(|index| rotated(&log, index)))
            .map(|path| {
                std::fs::metadata(&path)
                    .map(|metadata| metadata.len())
                    .unwrap_or(0)
            })
            .sum();
        assert!(
            total <= 4 * MAX_LOG_FILE_SIZE + 1024 * 1024,
            "total log usage {total} exceeds the bounded budget"
        );
        logger.close().expect("close logger");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotation_drops_the_oldest_file_and_shifts_history() {
        let dir = temp_dir("shift");
        let log = dir.join("nexcabd.log");
        std::fs::write(rotated(&log, 3), b"oldest").expect("seed .3");
        std::fs::write(rotated(&log, 2), b"middle").expect("seed .2");
        std::fs::write(rotated(&log, 1), b"newest").expect("seed .1");
        // Pre-seed the current file past the cap so the next record rotates.
        std::fs::write(&log, vec![b'z'; MAX_LOG_FILE_SIZE as usize]).expect("fill current");
        let mut logger = Logger::open(&log).expect("open logger");
        logger.info("trigger").expect("trigger record");

        assert_eq!(
            std::fs::read(rotated(&log, 2)).expect("read .2"),
            b"newest",
            ".1 content must shift to .2"
        );
        assert_eq!(
            std::fs::read(rotated(&log, 3)).expect("read .3"),
            b"middle",
            ".2 content must shift to .3"
        );
        let oldest = std::fs::read(rotated(&log, 1)).expect("read .1");
        assert!(
            oldest.len() == MAX_LOG_FILE_SIZE as usize && oldest.iter().all(|&b| b == b'z'),
            "rotated .1 must hold the previous current file"
        );
        assert!(
            std::fs::read_to_string(&log)
                .expect("read current")
                .contains("trigger"),
            "the triggering record lands in the fresh current file"
        );
        assert!(
            logger.last_rotation_error().is_none(),
            "rotation must succeed: {:?}",
            logger.last_rotation_error()
        );
        logger.close().expect("close logger");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn over_long_record_is_truncated_with_marker() {
        let dir = temp_dir("truncate");
        let log = dir.join("nexcabd.log");
        let mut logger = Logger::open(&log).expect("open logger");
        let huge = "q".repeat(MAX_LOG_RECORD_BYTES * 3);
        logger.info(&huge).expect("write huge record");
        logger.close().expect("close logger");

        let lines = read_lines(&log);
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(
            line.len() <= MAX_LOG_RECORD_BYTES + 32,
            "truncated line {} bytes exceeds the record budget",
            line.len()
        );
        assert!(line.contains(TRUNCATED_MARKER), "missing truncation marker");
        assert!(line.contains('q'), "truncated body lost");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn multi_byte_truncation_stays_on_char_boundaries() {
        let dir = temp_dir("truncate-utf8");
        let log = dir.join("nexcabd.log");
        let mut logger = Logger::open(&log).expect("open logger");
        let huge = "é中".repeat(MAX_LOG_RECORD_BYTES);
        logger.info(&huge).expect("write multibyte record");
        logger.close().expect("close logger");

        let lines = read_lines(&log);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(TRUNCATED_MARKER));
        assert!(std::str::from_utf8(lines[0].as_bytes()).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pem_blocks_are_redacted_and_records_stay_single_line() {
        let dir = temp_dir("redact");
        let log = dir.join("nexcabd.log");
        let mut logger = Logger::open(&log).expect("open logger");
        let message = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-material\n-----END OPENSSH PRIVATE KEY-----\nafter";
        logger.info(message).expect("write record");
        logger.close().expect("close logger");

        let lines = read_lines(&log);
        assert_eq!(lines.len(), 1, "PEM newlines must be collapsed");
        let line = &lines[0];
        assert!(
            line.contains(REDACTED_PLACEHOLDER),
            "PEM block not redacted"
        );
        assert!(!line.contains("secret-material"), "secret leaked");
        assert!(redact_secrets("no pem here") == "no pem here");
        assert_eq!(
            sanitize_log_message("a\nb\rc"),
            "a b c",
            "line breaks must collapse"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn concurrent_writers_keep_every_record_intact() {
        let dir = temp_dir("concurrent");
        let log = dir.join("nexcabd.log");
        let logger = Arc::new(Mutex::new(Logger::open(&log).expect("open logger")));
        let threads: Vec<_> = (0..8)
            .map(|worker| {
                let logger = Arc::clone(&logger);
                thread::spawn(move || {
                    for index in 0..500 {
                        logger
                            .lock()
                            .expect("lock")
                            .info(&format!("worker{worker} record{index}"))
                            .expect("concurrent write");
                    }
                })
            })
            .collect();
        for handle in threads {
            handle.join().expect("writer thread panicked");
        }
        let mut guard = logger.lock().expect("lock");
        guard.flush().expect("flush");
        drop(guard);

        let lines = read_lines(&log);
        assert_eq!(lines.len(), 8 * 500, "every record must be present");
        for line in &lines {
            let parts: Vec<&str> = line.splitn(3, ' ').collect();
            assert_eq!(parts.len(), 3, "record lost its shape: {line}");
            assert!(parts[0].parse::<u64>().is_ok(), "missing timestamp");
            assert_eq!(parts[1], "INFO");
            assert!(parts[2].starts_with("worker"), "record body lost: {line}");
        }
        // Dropping the logger closes the file; a final flush happened above.
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotation_failure_keeps_logging_and_stays_visible() {
        let dir = temp_dir("read-only");
        let inner = dir.join("logs");
        std::fs::create_dir_all(&inner).expect("create logs dir");
        let log = inner.join("nexcabd.log");
        std::fs::write(&log, vec![b'y'; MAX_LOG_FILE_SIZE as usize]).expect("fill current");
        let mut logger = Logger::open(&log).expect("open logger");
        // Make the directory read-only so every rename/remove in the rotation
        // chain fails while the already open file stays writable.
        #[cfg(unix)]
        set_read_only(&inner, true);
        // A directory cannot be removed as the oldest backup file on Windows.
        #[cfg(windows)]
        std::fs::create_dir(logger.rotated_path(MAX_ROTATED_FILES)).expect("block rotation");
        for index in 0..64 {
            logger
                .info(&format!("overflow-{index}"))
                .expect("write must continue after rotation failure");
        }
        assert!(
            logger.last_rotation_error().is_some(),
            "rotation failure must stay visible"
        );
        logger.flush().expect("flush");
        let size = std::fs::metadata(&log).expect("metadata").len();
        assert!(
            size > MAX_LOG_FILE_SIZE,
            "records must keep appending to the current file past the soft cap"
        );
        let lines = read_lines(&log);
        assert!(
            lines.iter().any(|line| line.contains("overflow-63")),
            "the newest record must be present"
        );
        logger.close().expect("close logger");
        #[cfg(unix)]
        set_read_only(&inner, false);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn open_rejects_non_regular_files() {
        let dir = temp_dir("not-a-file");
        let directory = dir.join("is-a-dir");
        std::fs::create_dir(&directory).expect("create directory");
        assert!(matches!(
            Logger::open(&directory),
            Err(LogError::NotAFile(_))
        ));
        let target = dir.join("target");
        std::fs::write(&target, b"data").expect("write target");
        let link = dir.join("link.log");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &link).expect("create symlink");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        assert!(matches!(Logger::open(&link), Err(LogError::NotAFile(_))));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotated_current_file_is_owner_only() {
        let dir = temp_dir("permissions");
        let log = dir.join("nexcabd.log");
        {
            let mut logger = Logger::open(&log).expect("open logger");
            logger.info("first").expect("write record");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "log file must be owner-only");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    fn set_read_only(path: &std::path::Path, read_only: bool) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if read_only { 0o555 } else { 0o755 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("set directory permissions");
    }
}
