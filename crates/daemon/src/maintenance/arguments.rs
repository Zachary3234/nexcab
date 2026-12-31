use super::*;

#[derive(Clone, Debug, Default)]
pub(super) struct Options {
    pub archive: Option<PathBuf>,
    pub expected: Option<String>,
    pub prefix: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub backup_dir: Option<PathBuf>,
    pub service: Option<bool>,
    pub dry_run: bool,
    pub status: bool,
    pub recover: bool,
    pub restore_backup: Option<PathBuf>,
    pub restore_prefix: Option<PathBuf>,
    pub restore_home: Option<PathBuf>,
}

impl Options {
    pub fn mode(&self) -> &'static str {
        if self.status {
            "status"
        } else if self.recover {
            "recover"
        } else if self.restore_backup.is_some() {
            "restore"
        } else {
            "upgrade"
        }
    }

    pub fn parse(args: &[OsString]) -> Result<Self> {
        let mut opts = Self::default();
        let mut iter = args.iter();
        let mut seen = std::collections::HashSet::new();
        while let Some(raw) = iter.next() {
            let arg = raw
                .to_str()
                .ok_or_else(|| rejected("expected a UTF-8 argument"))?;
            let (name, inline) = arg
                .split_once('=')
                .map_or((arg, None), |(a, b)| (a, Some(b)));
            if !seen.insert(name) {
                return Err(rejected(format!("duplicate argument: {name}")));
            }
            let mut value = || {
                inline
                    .or_else(|| iter.next().and_then(|s| s.to_str()).filter(|s| *s != "-h"))
                    .filter(|s| !s.is_empty() && !s.starts_with("--"))
                    .ok_or_else(|| rejected(format!("{name} requires a non-empty value")))
            };
            match name {
                "--archive" => opts.archive = Some(value()?.into()),
                "--expected-sha256" => opts.expected = Some(value()?.to_ascii_lowercase()),
                "--prefix" => opts.prefix = Some(value()?.into()),
                "--home" => opts.home = Some(value()?.into()),
                "--backup-dir" => opts.backup_dir = Some(value()?.into()),
                "--restore" => opts.restore_backup = Some(value()?.into()),
                "--restore-prefix" => opts.restore_prefix = Some(value()?.into()),
                "--restore-home" => opts.restore_home = Some(value()?.into()),
                _ if inline.is_some() => {
                    return Err(error(1, format!("{name} does not take a value")));
                }
                "--service" | "--no-service" => {
                    if opts.service.is_some() {
                        return Err(rejected("conflicting service options"));
                    }
                    opts.service = Some(name == "--service");
                }
                "--dry-run" => opts.dry_run = true,
                "--json" => {}
                "--status" => opts.status = true,
                "--recover" => opts.recover = true,
                _ => return Err(error(1, format!("unknown argument: {name}"))),
            }
        }
        let modes = [opts.status, opts.recover, opts.restore_backup.is_some()]
            .into_iter()
            .filter(|v| *v)
            .count();
        if modes > 1
            || (opts.restore_backup.is_none()
                && (opts.restore_prefix.is_some() || opts.restore_home.is_some()))
            || (modes > 0
                && (opts.archive.is_some()
                    || opts.expected.is_some()
                    || opts.backup_dir.is_some()
                    || opts.dry_run))
        {
            return Err(rejected(
                "conflicting operation arguments; --restore-prefix and --restore-home require --restore",
            ));
        }
        if modes == 0 {
            let (Some(_), Some(digest)) = (&opts.archive, &opts.expected) else {
                return Err(error(
                    1,
                    "--archive and --expected-sha256 are required for an upgrade",
                ));
            };
            if !is_digest(digest) {
                return Err(error(
                    1,
                    "--expected-sha256 must be 64 hexadecimal characters",
                ));
            }
        }
        Ok(opts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modes_are_disjoint_and_reject_missing_values() {
        for args in [
            "--status --recover",
            "--status --dry-run",
            "--restore-prefix x",
            "--status --prefix --home test",
            "--status --home=",
            "--status --home --help",
            "--status --home -h",
            "--recover --archive=test",
            "--archive a --expected-sha256 123",
            "--status --service --no-service",
            "--prefix a --prefix b --status",
            "--dry-run=false",
            "--unknown",
            "",
        ] {
            let values = args
                .split_whitespace()
                .map(OsString::from)
                .collect::<Vec<_>>();
            assert!(Options::parse(&values).is_err(), "{args}");
        }
        let digest = "A".repeat(64);
        let args = [
            "--archive=a",
            "--prefix",
            "a b",
            "--expected-sha256",
            &digest,
            "--no-service",
            "--dry-run",
        ]
        .map(OsString::from);
        let opts = Options::parse(&args).unwrap();
        assert_eq!(opts.prefix.as_deref(), Some(Path::new("a b")));
        assert_eq!(opts.service, Some(false));
        assert_eq!(opts.expected, Some(digest.to_lowercase()));
    }
}
