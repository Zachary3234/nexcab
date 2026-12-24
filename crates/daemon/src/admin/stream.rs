//! Interruptible wrapper for accepted administration streams.
//!
//! The resident daemon must stop within its shutdown budget even while a
//! connection keeps completing reads and writes successfully. The wrapper
//! checks the shutdown request before every underlying read or write attempt,
//! including retry attempts after `Interrupted` and `WouldBlock`, and never
//! fails an ordinary slow client while no shutdown is requested.
//!
//! [`WaitableStream`] abstracts readiness waiting so production wraps a
//! non-blocking platform stream and tests can drive always-ready synthetic
//! streams deterministically.

use std::io::{self, Read, Write};
use std::time::Duration;

/// Stream that can wait for readability or writability.
pub trait WaitableStream: Read + Write {
    /// Waits until the stream is readable or the timeout expires.
    fn wait_until_readable(&self, timeout: Duration) -> io::Result<()>;
    /// Waits until the stream is writable or the timeout expires.
    fn wait_until_writable(&self, timeout: Duration) -> io::Result<()>;
}

/// Stream wrapper that aborts every read and write once shutdown is requested.
pub struct ShutdownAwareStream<S, F> {
    inner: S,
    shutdown_requested: F,
    poll_interval: Duration,
}

impl<S, F: Fn() -> bool> ShutdownAwareStream<S, F> {
    /// Wraps `inner`, checking `shutdown_requested` before each I/O attempt.
    pub fn new(inner: S, shutdown_requested: F, poll_interval: Duration) -> Self {
        Self {
            inner,
            shutdown_requested,
            poll_interval,
        }
    }

    fn check_shutdown(&self) -> io::Result<()> {
        if (self.shutdown_requested)() {
            Err(io::Error::other("daemon shutdown requested"))
        } else {
            Ok(())
        }
    }
}

impl<S: WaitableStream, F: Fn() -> bool> Read for ShutdownAwareStream<S, F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            // Check before every underlying attempt so an always-ready stream
            // cannot keep completing successful reads after shutdown.
            self.check_shutdown()?;
            match self.inner.read(buffer) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.inner.wait_until_readable(self.poll_interval)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl<S: WaitableStream, F: Fn() -> bool> Write for ShutdownAwareStream<S, F> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        loop {
            // Partial and successful writes return to `write_all`; the next
            // write attempt re-checks shutdown before touching the stream.
            self.check_shutdown()?;
            match self.inner.write(buffer) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.inner.wait_until_writable(self.poll_interval)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(unix)]
impl WaitableStream for nexcab_platform::IpcStream {
    fn wait_until_readable(&self, timeout: Duration) -> io::Result<()> {
        self.wait_readable(timeout)
            .map(|_| ())
            .map_err(io::Error::other)
    }

    fn wait_until_writable(&self, timeout: Duration) -> io::Result<()> {
        self.wait_writable(timeout)
            .map(|_| ())
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::{ShutdownAwareStream, WaitableStream};

    const TEST_POLL_INTERVAL: Duration = Duration::from_millis(50);

    fn shutdown_flag() -> (Arc<AtomicBool>, impl Fn() -> bool) {
        let flag = Arc::new(AtomicBool::new(false));
        let shared = Arc::clone(&flag);
        (flag, move || shared.load(Ordering::SeqCst))
    }

    /// Stream where every read and write completes immediately and
    /// successfully, optionally requesting shutdown after a configured number
    /// of underlying operations.
    struct AlwaysReadyStream {
        flag: Arc<AtomicBool>,
        shutdown_after_reads: usize,
        shutdown_after_writes: usize,
        write_chunk: usize,
        read_calls: usize,
        write_calls: usize,
    }

    impl AlwaysReadyStream {
        fn new(flag: Arc<AtomicBool>) -> Self {
            Self {
                flag,
                shutdown_after_reads: usize::MAX,
                shutdown_after_writes: usize::MAX,
                write_chunk: usize::MAX,
                read_calls: 0,
                write_calls: 0,
            }
        }
    }

    impl Read for AlwaysReadyStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            assert!(!buffer.is_empty());
            self.read_calls += 1;
            if self.read_calls >= self.shutdown_after_reads {
                self.flag.store(true, Ordering::SeqCst);
            }
            buffer[0] = b'x';
            Ok(1)
        }
    }

    impl Write for AlwaysReadyStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.write_calls += 1;
            if self.write_calls >= self.shutdown_after_writes {
                self.flag.store(true, Ordering::SeqCst);
            }
            Ok(buffer.len().min(self.write_chunk))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl WaitableStream for AlwaysReadyStream {
        fn wait_until_readable(&self, _timeout: Duration) -> io::Result<()> {
            panic!("always-ready stream must never wait for readability");
        }

        fn wait_until_writable(&self, _timeout: Duration) -> io::Result<()> {
            panic!("always-ready stream must never wait for writability");
        }
    }

    #[test]
    fn always_ready_successful_reads_stop_after_shutdown() {
        let (flag, requested) = shutdown_flag();
        let mut stream = AlwaysReadyStream::new(flag);
        stream.shutdown_after_reads = 3;
        let mut wrapper = ShutdownAwareStream::new(stream, requested, TEST_POLL_INTERVAL);

        let mut outcomes = Vec::new();
        let mut buffer = [0u8; 1];
        // Bounded loop: an old implementation that only checked WouldBlock
        // would keep completing successful reads for all 10 attempts.
        for _ in 0..10 {
            match wrapper.read(&mut buffer) {
                Ok(count) => outcomes.push(Ok(count)),
                Err(error) => {
                    outcomes.push(Err(error));
                    break;
                }
            }
        }
        assert_eq!(
            outcomes.len(),
            4,
            "read must stop after the shutdown request"
        );
        assert!(outcomes[..3].iter().all(|outcome| matches!(outcome, Ok(1))));
        assert!(
            outcomes[3]
                .as_ref()
                .is_err_and(|error| error.to_string().contains("daemon shutdown requested"))
        );
        assert_eq!(wrapper.inner.read_calls, 3);
    }

    #[test]
    fn always_ready_successful_writes_stop_after_shutdown() {
        let (flag, requested) = shutdown_flag();
        let mut stream = AlwaysReadyStream::new(flag);
        stream.shutdown_after_writes = 2;
        let mut wrapper = ShutdownAwareStream::new(stream, requested, TEST_POLL_INTERVAL);

        let mut outcomes = Vec::new();
        for _ in 0..10 {
            match wrapper.write(b"x") {
                Ok(count) => outcomes.push(Ok(count)),
                Err(error) => {
                    outcomes.push(Err(error));
                    break;
                }
            }
        }
        assert_eq!(
            outcomes.len(),
            3,
            "write must stop after the shutdown request"
        );
        assert!(matches!(outcomes[0], Ok(1)));
        assert!(matches!(outcomes[1], Ok(1)));
        assert!(outcomes[2].is_err());
        assert_eq!(wrapper.inner.write_calls, 2);
    }

    #[test]
    fn partial_writes_stop_before_the_next_attempt() {
        let (flag, requested) = shutdown_flag();
        let mut stream = AlwaysReadyStream::new(flag);
        stream.shutdown_after_writes = 3;
        stream.write_chunk = 1;
        let mut wrapper = ShutdownAwareStream::new(stream, requested, TEST_POLL_INTERVAL);

        let outcome = wrapper.write_all(&[b'x'; 8]);
        assert!(
            outcome
                .as_ref()
                .is_err_and(|error| error.to_string().contains("daemon shutdown requested")),
            "unexpected write_all outcome: {outcome:?}"
        );
        assert_eq!(wrapper.inner.write_calls, 3);
    }

    /// Stream that returns a retryable error once and flips the shutdown flag.
    struct RetryStream {
        flag: Arc<AtomicBool>,
        error_kind: io::ErrorKind,
        read_calls: usize,
        write_calls: usize,
        read_waits: std::cell::Cell<usize>,
        write_waits: std::cell::Cell<usize>,
    }

    impl Read for RetryStream {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            self.read_calls += 1;
            self.flag.store(true, Ordering::SeqCst);
            Err(io::Error::from(self.error_kind))
        }
    }

    impl Write for RetryStream {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            self.write_calls += 1;
            self.flag.store(true, Ordering::SeqCst);
            Err(io::Error::from(self.error_kind))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl WaitableStream for RetryStream {
        fn wait_until_readable(&self, _timeout: Duration) -> io::Result<()> {
            self.read_waits.set(self.read_waits.get() + 1);
            Ok(())
        }

        fn wait_until_writable(&self, _timeout: Duration) -> io::Result<()> {
            self.write_waits.set(self.write_waits.get() + 1);
            Ok(())
        }
    }

    fn retry_stream(error_kind: io::ErrorKind) -> (Arc<AtomicBool>, RetryStream) {
        let flag = Arc::new(AtomicBool::new(false));
        let stream = RetryStream {
            flag: Arc::clone(&flag),
            error_kind,
            read_calls: 0,
            write_calls: 0,
            read_waits: std::cell::Cell::new(0),
            write_waits: std::cell::Cell::new(0),
        };
        (flag, stream)
    }

    #[test]
    fn retry_paths_check_shutdown_before_the_next_attempt() {
        for error_kind in [io::ErrorKind::Interrupted, io::ErrorKind::WouldBlock] {
            let (flag, stream) = retry_stream(error_kind);
            let shared = Arc::clone(&flag);
            let mut wrapper = ShutdownAwareStream::new(
                stream,
                move || shared.load(Ordering::SeqCst),
                TEST_POLL_INTERVAL,
            );
            let mut buffer = [0u8; 1];
            assert!(
                wrapper.read(&mut buffer).is_err(),
                "read retry must stop after shutdown for {error_kind:?}"
            );
            assert_eq!(wrapper.inner.read_calls, 1);
            let expected_waits = usize::from(error_kind == io::ErrorKind::WouldBlock);
            assert_eq!(wrapper.inner.read_waits.get(), expected_waits);

            let (flag, stream) = retry_stream(error_kind);
            let shared = Arc::clone(&flag);
            let mut wrapper = ShutdownAwareStream::new(
                stream,
                move || shared.load(Ordering::SeqCst),
                TEST_POLL_INTERVAL,
            );
            assert!(
                wrapper.write(b"x").is_err(),
                "write retry must stop after shutdown for {error_kind:?}"
            );
            assert_eq!(wrapper.inner.write_calls, 1);
            assert_eq!(wrapper.inner.write_waits.get(), expected_waits);
        }
    }
    /// Stream whose reads always block (WouldBlock) and whose readiness wait
    /// gives the test thread a bounded chance to observe external state.
    struct BlockingWaitStream;

    impl Read for BlockingWaitStream {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
    }

    impl Write for BlockingWaitStream {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl WaitableStream for BlockingWaitStream {
        fn wait_until_readable(&self, _timeout: Duration) -> io::Result<()> {
            std::thread::sleep(Duration::from_millis(2));
            Ok(())
        }

        fn wait_until_writable(&self, _timeout: Duration) -> io::Result<()> {
            std::thread::sleep(Duration::from_millis(2));
            Ok(())
        }
    }

    #[test]
    fn blocked_residual_frame_read_wakes_without_management_traffic() {
        use nexcab_gateway::{StopCause, StopCoordinator};
        use std::time::Instant;

        let coordinator = Arc::new(StopCoordinator::new());
        let predicate_coordinator = Arc::clone(&coordinator);
        let requested = move || {
            predicate_coordinator.observe_stop(StopCause::GatewayFailed)
                || predicate_coordinator.thread_exited()
                || predicate_coordinator.has_failure()
        };
        let mut wrapper =
            ShutdownAwareStream::new(BlockingWaitStream, requested, Duration::from_millis(2));
        let started = Instant::now();
        let handle = std::thread::spawn(move || {
            let mut byte = [0u8; 1];
            let result = wrapper.read(&mut byte);
            result.is_err()
        });
        std::thread::sleep(Duration::from_millis(15));
        coordinator.mark_failure_cause(StopCause::ThreadExitedUnexpected);
        coordinator.mark_thread_exited();
        assert!(handle.join().expect("reader thread"));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "blocked residual-frame read must wake after thread exit"
        );
    }
}
