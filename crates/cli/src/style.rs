//! Terminal presentation only. Protocol payloads and machine output bypass this module.
use std::fmt::Display;
use std::io::{self, IsTerminal};
use std::sync::LazyLock;

pub(super) static OUT: LazyLock<Style> = LazyLock::new(|| Style::detect(false));
static ERR: LazyLock<Style> = LazyLock::new(|| Style::detect(true));

pub(super) fn error(message: impl Display) {
    eprintln!("{} {message}", ERR.red("nexcab:"));
}

// Peer labels cannot create additional rows or inject terminal controls.
pub(super) fn label(value: &str) -> String {
    value.replace(char::is_control, " ")
}

pub(super) struct Style(bool);

impl Style {
    fn detect(stderr: bool) -> Self {
        if std::env::var_os("NO_COLOR").is_some_and(|s| !s.is_empty())
            || std::env::var_os("TERM").is_some_and(|s| s == "dumb")
        {
            return Self(false);
        }
        let mode = std::env::var_os("NEXCAB_COLOR");
        match mode.as_deref().map(|s| s.to_str().unwrap_or("")) {
            Some("always") => Self(true),
            None | Some("auto") => Self(supports_ansi(stderr)),
            _ => Self(false),
        }
    }

    fn paint(&self, code: &str, text: impl Display) -> String {
        if self.0 {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub(super) fn title(&self, text: impl Display) -> String {
        self.paint("1", text)
    }

    pub(super) fn underline(&self, text: impl Display) -> String {
        self.paint("4", text)
    }

    pub(super) fn warning(&self, text: &str) -> String {
        self.paint("33", text)
    }

    pub(super) fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }

    pub(super) fn status(&self, state: &str) -> String {
        match state {
            "online" | "active" | "healthy" => self.paint("32", state),
            "offline" | "unhealthy" | "conflict" => self.red(state),
            "connecting" | "unavailable" | "unallocated" => self.warning(state),
            _ => state.to_owned(),
        }
    }

    // Only the static CLI help templates go through this formatter. Keep all
    // whitespace, punctuation and line endings identical to the plain text.
    pub(super) fn help(&self, text: &str) -> String {
        if !self.0 {
            return text.to_owned();
        }
        let mut result = String::new();
        let mut commands = false;
        for mut line in text.split_inclusive('\n') {
            if !line.starts_with(char::is_whitespace)
                && let Some((section, rest)) = line.split_once(':')
            {
                commands = matches!(section, "Commands" | "Options");
                result.push_str(&self.underline(format_args!("{section}:")));
                line = rest;
            }
            let mut command = commands && line.starts_with("  ") && !line.starts_with("   ");
            for part in line.split_inclusive(char::is_whitespace) {
                let word = part.trim_end();
                if word.is_empty() {
                    result.push_str(part);
                    continue;
                }
                if command || word == "nexcab" || word.starts_with("--") || word.starts_with("[--")
                {
                    result.push_str(&self.title(word));
                    result.push_str(&part[word.len()..]);
                } else {
                    result.push_str(part);
                }
                command = word == "nexcab";
            }
        }
        result
    }
}

fn supports_ansi(stderr: bool) -> bool {
    let terminal = if stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::{
            ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
        };
        let handle = if stderr {
            io::stderr().as_raw_handle()
        } else {
            io::stdout().as_raw_handle()
        };
        let required = ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        let mut mode = 0;
        // SAFETY: the handle belongs to a standard stream. The call only reads
        // the mode and writes to the provided local variable.
        terminal && unsafe { GetConsoleMode(handle, &mut mode) } != 0 && mode & required == required
    }
    #[cfg(not(windows))]
    terminal
}
