//! Authoritative service files and guarded operations on the service tree.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use super::files_platform::{Directory, Identity, Kind, file_identity};
use super::{ServiceError, ServiceLayout};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ServiceFile {
    pub(super) text: String,
    stamp: Option<(Identity, Identity)>,
}

#[cfg(test)]
impl ServiceFile {
    pub(super) fn fixture(text: String) -> Self {
        Self { text, stamp: None }
    }
}

pub(super) trait ServiceFileStore: Send + Sync {
    fn load_all(&self) -> Result<Vec<(String, ServiceFile)>, ServiceError>;
    fn create(&self, group: &str, text: &str) -> Result<Option<ServiceFile>, ServiceError>;
    fn replace(
        &self,
        group: &str,
        expected: &ServiceFile,
        text: &str,
    ) -> Result<ServiceFile, ServiceError>;
    fn remove(&self, group: &str, expected: &ServiceFile) -> Result<(), ServiceError>;
}

pub(super) struct TomlFileStore {
    path: PathBuf,
    root: Option<Arc<Directory>>,
    layout: ServiceLayout,
}

impl TomlFileStore {
    pub(super) fn new(path: PathBuf, layout: ServiceLayout) -> Result<Self, ServiceError> {
        let root = if layout == ServiceLayout::Tree {
            Some(Arc::new(guarded(
                "",
                "open service directory",
                Directory::open(&path, true),
            )?))
        } else {
            None
        };
        Ok(Self { path, root, layout })
    }

    fn root(&self) -> Result<Arc<Directory>, ServiceError> {
        if let Some(root) = &self.root {
            Ok(Arc::clone(root))
        } else {
            guarded(
                "",
                "open service directory",
                Directory::open(&self.path, false),
            )
            .map(Arc::new)
        }
    }

    fn parent(&self, group: &str, create: bool) -> Result<Vec<Arc<Directory>>, ServiceError> {
        let mut chain = vec![self.root()?];
        let Some((path, _)) = group.rsplit_once('/') else {
            return Ok(chain);
        };
        for segment in path.split('/') {
            let parent = chain.last().expect("root directory is open");
            let child = if find_exact(parent, group, segment, self.layout)? {
                parent.child(segment)
            } else if create {
                self.verify_chain(group, &chain)?;
                match parent.create_dir(segment) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(failed(group, "create service directory", error)),
                }
                if !find_exact(parent, group, segment, self.layout)? {
                    return Err(reload_required(group));
                }
                parent.child(segment)
            } else {
                return Err(reload_required(group));
            };
            chain.push(Arc::new(guarded(group, "open service directory", child)?));
        }
        Ok(chain)
    }

    fn verify_chain(&self, group: &str, chain: &[Arc<Directory>]) -> Result<(), ServiceError> {
        let mut current = guarded(
            group,
            "reopen service root",
            Directory::open(&self.path, self.layout == ServiceLayout::Tree),
        )?;
        let directories = group.split('/');
        for (depth, (expected, segment)) in chain.iter().zip(directories).enumerate() {
            if guarded(group, "inspect service directory", current.identity())?
                != guarded(group, "inspect service directory", expected.identity())?
            {
                return Err(reload_required(group));
            }
            if depth + 1 < chain.len() {
                if !find_exact(&current, group, segment, self.layout)? {
                    return Err(reload_required(group));
                }
                current = guarded(group, "reopen service directory", current.child(segment))?;
            }
        }
        Ok(())
    }

    fn walk(
        &self,
        chain: &mut Vec<Arc<Directory>>,
        prefix: &str,
        groups: &mut Vec<(String, ServiceFile)>,
    ) -> Result<(), ServiceError> {
        let directory = chain.last().expect("root directory is open");
        let entries = guarded(prefix, "list service directory", directory.entries())?;
        let mut siblings = BTreeMap::<String, (String, bool)>::new();
        let mut candidates = Vec::new();
        for name in entries {
            let name = name.into_string().map_err(|_| {
                failed(
                    prefix,
                    "list service directory",
                    "service name is not UTF-8",
                )
            })?;
            let toml = name.strip_suffix(".toml");
            if self.layout == ServiceLayout::Flat && toml.is_none() {
                continue;
            }
            let kind = match directory.kind(&name) {
                Err(error) if toml.is_none() && error.kind() == io::ErrorKind::NotFound => continue,
                result => guarded(prefix, "inspect service entry", result)?,
            };
            if kind == Kind::Link {
                return Err(failed(
                    prefix,
                    "inspect service entry",
                    format!("link or reparse point {name:?}"),
                ));
            }
            let relevant = toml.is_some() || kind == Kind::Directory;
            let folded = name.to_ascii_lowercase();
            if let Some((earlier, earlier_relevant)) = siblings.get(&folded) {
                if relevant || *earlier_relevant {
                    return Err(collision(prefix, earlier, &name));
                }
            } else {
                siblings.insert(folded, (name.clone(), relevant));
            }
            if relevant {
                candidates.push((name, kind));
            }
        }
        candidates.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        for (name, kind) in candidates {
            let directory = chain.last().expect("root directory is open");
            if kind == Kind::Directory && self.layout == ServiceLayout::Tree {
                let next = qualify(prefix, &name);
                let probe = qualify(&next, "a");
                // Validating the full path also bounds recursion and rejects
                // ".toml" directory segments even when the directory is empty.
                self.layout
                    .validate_group(&probe)
                    .map_err(|_| ServiceError::InvalidGroupId {
                        group_id: next.clone(),
                    })?;
                let child = guarded(&next, "open service directory", directory.child(&name))?;
                chain.push(Arc::new(child));
                self.walk(chain, &next, groups)?;
                self.verify_chain(&probe, chain)?;
                chain.pop();
            } else {
                let stem = name.strip_suffix(".toml").expect("selected service file");
                let group = qualify(prefix, stem);
                self.layout.validate_group(&group)?;
                let file =
                    read_file(directory, &group, &name)?.ok_or_else(|| reload_required(&group))?;
                groups.push((group, file));
            }
        }
        Ok(())
    }

    fn write(
        &self,
        group: &str,
        expected: Option<&ServiceFile>,
        text: &str,
    ) -> Result<Option<ServiceFile>, ServiceError> {
        let chain = self.parent(group, expected.is_none())?;
        let directory = chain.last().expect("root directory is open");
        let name = file_name(group);
        if !matches_expected(directory, group, &name, expected, self.layout)? {
            return Ok(None);
        }

        self.verify_chain(group, &chain)?;
        let temp = crate::atomic::next_temp_name();
        let mut file = guarded(
            group,
            "create temporary service file",
            directory.create_file(&temp),
        )?;
        let result = (|| {
            guarded(
                group,
                "sync temporary service file",
                crate::atomic::write_synced(&mut file, |file| file.write_all(text.as_bytes())),
            )?;
            let identity = guarded(
                group,
                "inspect temporary service file",
                file_identity(&file),
            )?;
            let parent = guarded(group, "inspect service directory", directory.identity())?;
            self.verify_chain(group, &chain)?;
            if !matches_expected(directory, group, &name, expected, self.layout)? {
                return Ok(None);
            }
            match directory.install(&temp, &name, expected.is_some()) {
                Err(error)
                    if expected.is_none() && error.kind() == io::ErrorKind::AlreadyExists =>
                {
                    Ok(None)
                }
                result => {
                    guarded(group, "publish service file", result)?;
                    Ok(Some(ServiceFile {
                        text: text.to_owned(),
                        stamp: Some((parent, identity)),
                    }))
                }
            }
        })();
        drop(file);
        let _ = directory.remove(&temp);
        directory.sync();
        result
    }
}

impl ServiceFileStore for TomlFileStore {
    fn load_all(&self) -> Result<Vec<(String, ServiceFile)>, ServiceError> {
        let mut chain = vec![self.root()?];
        self.verify_chain("", &chain)?;
        let mut groups = Vec::new();
        self.walk(&mut chain, "", &mut groups)?;
        self.verify_chain("", &chain)?;
        groups.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        Ok(groups)
    }

    fn create(&self, group: &str, text: &str) -> Result<Option<ServiceFile>, ServiceError> {
        self.write(group, None, text)
    }

    fn replace(
        &self,
        group: &str,
        expected: &ServiceFile,
        text: &str,
    ) -> Result<ServiceFile, ServiceError> {
        self.write(group, Some(expected), text)?
            .ok_or_else(|| reload_required(group))
    }

    fn remove(&self, group: &str, expected: &ServiceFile) -> Result<(), ServiceError> {
        let chain = self.parent(group, false)?;
        let directory = chain.last().expect("root directory is open");
        let name = file_name(group);
        self.verify_chain(group, &chain)?;
        matches_expected(directory, group, &name, Some(expected), self.layout)?;
        match directory.remove(&name) {
            Ok(()) => {
                directory.sync();
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(reload_required(group)),
            Err(error) => Err(failed(group, "remove service file", error)),
        }
    }
}

fn read_file(
    dir: &Directory,
    group: &str,
    name: &str,
) -> Result<Option<ServiceFile>, ServiceError> {
    let file_kind = match dir.kind(name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => guarded(group, "inspect service file", result)?,
    };
    if file_kind != Kind::File {
        return Err(failed(
            group,
            "inspect service file",
            "path is not a regular file",
        ));
    }
    let mut file = guarded(group, "open service file", dir.read(name))?;
    let before = guarded(group, "inspect service file", file.metadata())?;
    if !before.is_file() {
        return Err(failed(
            group,
            "open service file",
            "path is not a regular file",
        ));
    }
    let identity = guarded(group, "inspect service file", file_identity(&file))?;
    let parent = guarded(group, "inspect service directory", dir.identity())?;
    let mut text = String::new();
    guarded(group, "read service file", file.read_to_string(&mut text))?;
    let current = guarded(group, "recheck service file", dir.read(name))?;
    let after = guarded(group, "recheck service file", current.metadata())?;
    if guarded(group, "recheck service file", file_identity(&current))? != identity
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(reload_required(group));
    }
    Ok(Some(ServiceFile {
        text,
        stamp: Some((parent, identity)),
    }))
}

fn matches_expected(
    dir: &Directory,
    group: &str,
    name: &str,
    expected: Option<&ServiceFile>,
    layout: ServiceLayout,
) -> Result<bool, ServiceError> {
    let exists = find_exact(dir, group, name, layout)?;
    match expected {
        Some(expected) if exists && read_file(dir, group, name)?.as_ref() == Some(expected) => {
            Ok(true)
        }
        Some(_) => Err(reload_required(group)),
        None => Ok(!exists),
    }
}

fn find_exact(
    directory: &Directory,
    group: &str,
    name: &str,
    layout: ServiceLayout,
) -> Result<bool, ServiceError> {
    // Flat discovery owns only lowercase ".toml" names. Windows must also
    // guard other spellings because they may resolve to the same file.
    let check_all_names = cfg!(windows) || layout == ServiceLayout::Tree;
    let mut exact = false;
    for entry in guarded(group, "list service directory", directory.entries())? {
        if let Some(entry) = entry.to_str() {
            if entry == name {
                exact = true;
            } else if (check_all_names || entry.ends_with(".toml"))
                && entry.eq_ignore_ascii_case(name)
            {
                return Err(collision(group, entry, name));
            }
        }
    }
    Ok(exact)
}

fn qualify(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

fn file_name(group: &str) -> String {
    let leaf = group.rsplit('/').next().expect("validated group ID");
    format!("{leaf}.toml")
}

fn collision(group: &str, first: &str, second: &str) -> ServiceError {
    ServiceError::Conflict {
        message: format!(
            "service path {group:?} has a case collision between {first:?} and {second:?}"
        ),
    }
}

fn reload_required(group: &str) -> ServiceError {
    ServiceError::ReloadRequired {
        group_id: group.to_owned(),
    }
}

fn guarded<T>(group: &str, operation: &str, result: io::Result<T>) -> Result<T, ServiceError> {
    result.map_err(|error| failed(group, operation, error))
}

fn failed(group: &str, operation: &str, error: impl std::fmt::Display) -> ServiceError {
    ServiceError::CommitFailed {
        group_id: group.to_owned(),
        message: format!("{operation} failed: {error}"),
    }
}
