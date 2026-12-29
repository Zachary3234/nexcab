use std::ffi::OsString;
use std::os::windows::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use super::*;

pub(super) fn compile(program: &Path) -> Result<()> {
    let system_root = std::env::var_os("SystemRoot")
        .ok_or_else(|| blocked("Windows service wrapper compilation requires SystemRoot"))?;
    let framework = PathBuf::from(system_root).join(r"Microsoft.NET\Framework64\v4.0.30319");
    let output = program.join(WRAPPER);
    let mut child = Command::new(framework.join("csc.exe"))
        .arg("/target:exe")
        .arg(option("/reference:", &framework.join("System.dll")))
        .arg(option(
            "/reference:",
            &framework.join("System.ServiceProcess.dll"),
        ))
        .arg(option("/out:", &output))
        .arg(program.join("NexCabService.cs"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|error| {
            blocked(format!(
                "Windows service wrapper compilation failed: {error}"
            ))
        })?;

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() && plain_file(&output) => return Ok(()),
            Ok(Some(_)) => return Err(blocked("Windows service wrapper compilation failed")),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            outcome => {
                let _ = child.kill();
                let _ = child.wait();
                let detail = outcome.err().map_or_else(
                    || "compiler timed out".to_owned(),
                    |error| error.to_string(),
                );
                return Err(blocked(format!(
                    "Windows service wrapper compilation failed: {detail}"
                )));
            }
        }
    }
}

fn option(name: &str, path: &Path) -> OsString {
    let mut argument = OsString::from(name);
    argument.push(path);
    argument
}
