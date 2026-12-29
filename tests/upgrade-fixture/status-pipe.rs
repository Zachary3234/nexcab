//! Test-only Linux launcher that puts the upgrade report through a one-page pipe.

use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::process::{self, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;
const F_SETPIPE_SZ: i32 = 1031;

unsafe extern "C" {
    fn getpagesize() -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
}

fn run() -> io::Result<i32> {
    // SAFETY: getpagesize has no input arguments.
    let page_size = unsafe { getpagesize() };
    let mut args = env::args_os().skip(1);
    let program = args.next().ok_or(io::Error::other("missing program"))?;
    if program == "--page-size" {
        println!("{page_size}");
        return Ok(0);
    }

    let mut fds = [-1; 2];
    // SAFETY: fds points to writable space for both descriptors allocated by pipe.
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe succeeded and returned two distinct owned descriptors.
    let (mut reader, writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    for fd in fds {
        // SAFETY: the descriptor is owned by a live File and the command takes an int flag.
        if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: the write descriptor is open and the command takes the desired size as an int.
    let actual_size = unsafe { fcntl(fds[1], F_SETPIPE_SZ, page_size) };
    if actual_size < 0 {
        return Err(io::Error::last_os_error());
    }
    if actual_size != page_size {
        return Err(io::Error::other(format!(
            "expected a {page_size}-byte pipe, got {actual_size}"
        )));
    }

    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or(io::Error::other("missing stderr pipe"))?;
    let output = thread::spawn(move || {
        let mut stdout = io::stdout();
        io::copy(&mut reader, &mut stdout)?;
        stdout.flush()
    });
    let errors = thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes)?;
        io::stderr().write_all(&bytes)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other("status command timed out"));
        }
        thread::sleep(Duration::from_millis(10));
    };
    output.join().expect("status stdout reader panicked")?;
    errors.join().expect("status stderr reader panicked")?;
    Ok(status.code().unwrap_or(1))
}

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(error) => {
            eprintln!("status-pipe: {error}");
            process::exit(1);
        }
    }
}
