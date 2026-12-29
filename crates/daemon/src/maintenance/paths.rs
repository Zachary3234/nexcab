//! Resolve the installation and its state without creating or initializing a home.
use super::*;
use std::collections::BTreeMap;
use std::env;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Record {
    pub prefix: PathBuf,
    pub home: PathBuf,
    pub version: String,
    pub service: String,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Context {
    pub prefix: PathBuf,
    pub program_dir: PathBuf,
    pub record: Option<Record>,
    pub home: PathBuf,
    pub unit_path: PathBuf,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub lock_path: PathBuf,
    pub identity_key_path: PathBuf,
    pub state_dir: PathBuf,
    pub state_file: PathBuf,
    pub options: Options,
}

pub(super) fn parent(path: &Path) -> Result<&Path> {
    path.parent()
        .ok_or_else(|| rejected("expected a path with a parent directory"))
}

pub(super) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut result = path.as_os_str().to_owned();
    result.push(suffix);
    result.into()
}

pub(super) fn version(s: &str) -> Result<[u64; 3]> {
    let mut parts = s.split('.');
    let mut values = [0; 3];
    for item in &mut values {
        *item = parts
            .next()
            .filter(|s| s.bytes().all(|ch| ch.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| rejected("invalid package version"))?;
    }
    if parts.next().is_some() {
        return Err(rejected("invalid package version"));
    }
    Ok(values)
}

pub(super) fn parse_record(path: &Path) -> Result<Record> {
    let invalid = || rejected(format!("invalid install record: {}", path.display()));
    if !plain_file(path) {
        return Err(invalid());
    }
    let text = fs::read_to_string(path).map_err(|_| invalid())?;
    let mut fields = BTreeMap::new();
    for line in text.lines().filter(|s| !s.is_empty()) {
        let (key, value) = line
            .strip_prefix("NEXCAB_")
            .and_then(|s| s.split_once('='))
            .ok_or_else(invalid)?;
        #[cfg(unix)]
        let value = value
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .filter(|s| !s.contains('\''))
            .ok_or_else(invalid)?;
        if value.is_empty()
            || value.chars().any(char::is_control)
            || fields.insert(key, value).is_some()
        {
            return Err(invalid());
        }
    }
    if fields.len() != 4 {
        return Err(invalid());
    }
    let get = |key: &str| fields.get(key).copied().ok_or_else(invalid);
    let product = get("VERSION")?;
    version(product).map_err(|_| invalid())?;
    #[cfg(unix)]
    let (prefix, home, service) = {
        if get("UNIT")? != "nexcab.service" {
            return Err(invalid());
        }
        (
            PathBuf::from(get("PREFIX")?),
            PathBuf::from(get("HOME")?),
            "none",
        )
    };
    #[cfg(windows)]
    let (prefix, home, service) = {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let decode = |key: &str| -> Result<PathBuf> {
            let encoded = get(key)?;
            let raw = STANDARD.decode(encoded).map_err(|_| invalid())?;
            if STANDARD.encode(&raw) != encoded {
                return Err(invalid());
            }
            let decoded = String::from_utf8(raw).map_err(|_| invalid())?;
            if decoded.chars().any(char::is_control)
                || !matches!(
                    decoded.as_bytes(),
                    [b'a'..=b'z' | b'A'..=b'Z', b':', b'\\', ..]
                )
            {
                return Err(invalid());
            }
            Ok(decoded.into())
        };
        let service = get("SERVICE")?;
        if !matches!(service, "none" | "NexCabDaemon") {
            return Err(invalid());
        }
        (decode("PREFIX_B64")?, decode("HOME_B64")?, service)
    };
    if !prefix.is_absolute() || !home.is_absolute() {
        return Err(invalid());
    }
    Ok(Record {
        prefix,
        home,
        version: product.to_owned(),
        service: service.to_owned(),
    })
}

pub(super) fn record_text(prefix: &Path, home: &Path, version: &str, service: &str) -> String {
    #[cfg(unix)]
    {
        let _ = service;
        format!(
            "NEXCAB_VERSION='{version}'\nNEXCAB_PREFIX='{}'\nNEXCAB_HOME='{}'\nNEXCAB_UNIT='nexcab.service'\n",
            prefix.display(),
            home.display()
        )
    }
    #[cfg(windows)]
    {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let encode = |path: &Path| STANDARD.encode(path.to_string_lossy().as_bytes());
        format!(
            "NEXCAB_VERSION={version}\nNEXCAB_PREFIX_B64={}\nNEXCAB_HOME_B64={}\nNEXCAB_SERVICE={service}\n",
            encode(prefix),
            encode(home)
        )
    }
}

pub(super) fn absolute(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty()
        || path
            .to_str()
            .is_none_or(|p| p.chars().any(char::is_control))
    {
        return Err(rejected("invalid or empty path"));
    }
    #[cfg(windows)]
    {
        canonical(path)
    }
    #[cfg(unix)]
    {
        use std::path::Component;
        let mut resolved = PathBuf::new();
        for c in std::path::absolute(path)?.components() {
            match c {
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::CurDir => {}
                _ => resolved.push(c),
            }
        }
        Ok(resolved)
    }
}

pub(super) fn canonical(path: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    {
        service::canonical_windows(path).map_err(|e| rejected(e.message))
    }
    #[cfg(unix)]
    {
        let path = absolute(path)?;
        let mut base = path.as_path();
        while !exists(base) {
            base = parent(base)?;
        }
        let suffix = path
            .strip_prefix(base)
            .map_err(|_| rejected("invalid path"))?;
        let mut resolved = fs::canonicalize(base)
            .map_err(|_| rejected(format!("cannot resolve path: {}", base.display())))?;
        if !suffix.as_os_str().is_empty() {
            resolved.push(suffix);
        }
        Ok(resolved)
    }
}

pub(super) fn contains(root: &Path, path: &Path) -> bool {
    if root.as_os_str().is_empty() || path.as_os_str().is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        Path::new(&path.to_string_lossy().to_uppercase())
            .starts_with(root.to_string_lossy().to_uppercase())
    }
    #[cfg(unix)]
    {
        path.starts_with(root)
    }
}

pub(super) fn overlap(a: &Path, b: &Path) -> bool {
    contains(a, b) || contains(b, a)
}

pub(super) fn user_home() -> Result<PathBuf> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| error(1, format!("{name} is not set to an absolute path")))
}

pub(super) fn program_root(prefix: &Path) -> PathBuf {
    if cfg!(windows) {
        prefix.to_owned()
    } else {
        prefix.join("lib/nexcab")
    }
}

pub(super) fn state_root(prefix: &Path) -> PathBuf {
    if cfg!(windows) {
        suffixed(prefix, ".nexcab-upgrade-state")
    } else {
        prefix.join("lib/nexcab-upgrade-state")
    }
}

pub(super) fn backup_root(prefix: &Path) -> PathBuf {
    if cfg!(windows) {
        suffixed(prefix, ".nexcab-backups")
    } else {
        prefix.join("backups")
    }
}

#[cfg(windows)]
pub(super) fn check_layout(prefix: &Path, home: &Path) -> Result<()> {
    for root in [
        program_root(prefix),
        suffixed(prefix, ".old"),
        state_root(prefix),
        backup_root(prefix),
    ] {
        if overlap(home, &root) {
            return Err(rejected("unsafe or overlapping installation roots"));
        }
    }
    Ok(())
}

pub(super) fn check_ancestors(path: &Path) -> Result<()> {
    #[cfg(windows)]
    service::check_ancestors(path)?;
    if canonical(path)? != path {
        return Err(rejected(format!(
            "unsafe installation path: {}",
            path.display()
        )));
    }
    Ok(())
}

impl Context {
    pub fn hint(opts: &Options) -> Result<Self> {
        let user = user_home()?;
        #[cfg(unix)]
        let default = user.join(".local");
        #[cfg(windows)]
        let default = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user.join("AppData/Local"))
            .join("Programs")
            .join("nexcab");
        let prefix = absolute(opts.prefix.as_deref().unwrap_or(&default))?;
        #[cfg(unix)]
        if !prefix.starts_with(&user) {
            return Err(rejected(format!(
                "prefix must live inside the user home directory: {}",
                prefix.display()
            )));
        }
        let program_dir = program_root(&prefix);
        let state_dir = state_root(&prefix);
        for dir in [&prefix, &program_dir, &state_dir] {
            check_ancestors(dir)?;
        }
        #[cfg(unix)]
        let unit_path = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| user.join(".config"))
            .join("systemd/user/nexcab.service");
        #[cfg(windows)]
        let unit_path = PathBuf::from("NexCabDaemon");
        Ok(Self {
            options: opts.clone(),
            prefix,
            program_dir,
            state_file: state_dir.join(".upgrade-state.json"),
            state_dir,
            unit_path,
            ..Self::default()
        })
    }

    pub fn resolve(opts: &Options, require_install: bool) -> Result<Self> {
        let mut ctx = Self::hint(opts)?;
        let path = ctx.program_dir.join(".nexcab-install.env");
        let record = match parse_record(&path) {
            Ok(record) if record.prefix == ctx.prefix => Some(record),
            _ if require_install => {
                return Err(rejected(format!(
                    "no nexcab installation with an identifiable install record at {}; verify the standalone installation source or use the original package manager",
                    ctx.program_dir.display()
                )));
            }
            _ => None,
        };
        let requested = opts.home.as_deref().map(absolute).transpose()?;
        let known = record
            .as_ref()
            .map(|record| record.home.clone())
            .or_else(|| {
                load(&ctx)
                    .ok()
                    .flatten()
                    .and_then(|s| s["home"].as_str().map(PathBuf::from))
            });
        if let (Some(path), Some(other)) = (&known, &requested)
            && path != other
        {
            return Err(rejected(
                "--home does not match the install record home or the home recorded in the upgrade ledger",
            ));
        }
        if let Some(home) = known.or(requested) {
            check_ancestors(&home)?;
            check_ancestors(&home.join("data"))?;
            #[cfg(unix)]
            {
                let user = user_home()?;
                if !home.starts_with(&user)
                    || home == user
                    || overlap(&home, &ctx.prefix.join("lib"))
                    || [&home, &ctx.prefix]
                        .iter()
                        .any(|s| s.to_string_lossy().contains('\''))
                {
                    return Err(rejected("unsafe or overlapping installation roots"));
                }
            }
            #[cfg(windows)]
            check_layout(&ctx.prefix, &home)?;
            ctx.config_path = home.join("config.toml");
            ctx.data_dir = home.join("data");
            ctx.db_path = ctx.data_dir.join("nexcab.sqlite");
            ctx.lock_path = ctx.data_dir.join("nexcab.lock");
            ctx.identity_key_path = home.join("identity").join("node_key");
            ctx.home = home;
        }
        ctx.record = record;
        Ok(ctx)
    }
}
