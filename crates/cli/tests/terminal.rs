//! Formatting is optional and must not change the underlying text or exit status.
use std::process::Command;

fn cli(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nexcab"));
    cmd.args(args)
        .env_remove("NO_COLOR")
        .env_remove("NEXCAB_COLOR")
        .env("TERM", "xterm");
    cmd
}

#[test]
fn all_help_pages_preserve_exact_text_when_styled() {
    for args in [
        &[][..],
        &["--help"],
        &["node", "--help"],
        &["service", "--help"],
        &["update", "--help"],
    ] {
        let plain = cli(args).output().unwrap();
        assert!(plain.status.success());
        assert!(!plain.stdout.contains(&0x1b));
        let styled = cli(args).env("NEXCAB_COLOR", "always").output().unwrap();
        assert!(styled.status.success() && styled.stderr.is_empty());
        let text = String::from_utf8(styled.stdout).unwrap();
        assert!(text.contains("\x1b[4mUsage:\x1b[0m"));
        assert!(text.contains("\x1b[1mnexcab\x1b[0m"));
        for line in text.lines() {
            assert_eq!(
                line.matches("\x1b[").count(),
                2 * line.matches("\x1b[0m").count()
            );
        }
        let stripped = text
            .replace("\x1b[4m", "")
            .replace("\x1b[1m", "")
            .replace("\x1b[0m", "");
        assert_eq!(stripped.as_bytes(), plain.stdout);
    }
}

#[test]
fn disabling_styles_wins_over_forcing_and_machine_output_stays_plain() {
    let args = ["services", "first", "extra"];
    let plain = cli(&args).output().unwrap();
    assert_eq!(plain.status.code(), Some(2));
    assert!(plain.stdout.is_empty() && !plain.stderr.contains(&0x1b));
    for (name, value) in [
        ("TERM", "dumb"),
        ("NO_COLOR", "0"),
        ("NEXCAB_COLOR", "never"),
        ("NEXCAB_COLOR", "auto"),
        ("NEXCAB_COLOR", "invalid"),
    ] {
        let output = cli(&args)
            .env("NEXCAB_COLOR", "always")
            .env(name, value)
            .output()
            .unwrap();
        assert_eq!(output, plain);
    }
    let styled = cli(&args)
        .env("NEXCAB_COLOR", "always")
        .env("NO_COLOR", "")
        .output()
        .unwrap();
    assert_eq!(styled.status, plain.status);
    assert!(styled.stderr.starts_with(b"\x1b[31mnexcab:\x1b[0m "));
    let version = cli(&["--version"])
        .env("NEXCAB_COLOR", "always")
        .output()
        .unwrap();
    assert!(!version.stdout.contains(&0x1b));
    assert!(version.status.success() && version.stderr.is_empty());
}
