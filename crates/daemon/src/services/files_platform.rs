use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::services) enum Kind {
    Directory,
    File,
    Link,
    Other,
}

pub(in crate::services) type Identity = (u64, u64);

#[cfg(unix)]
mod native {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::fs::OpenOptions;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    const OPEN_DIRECTORY: libc::c_int = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    pub(in crate::services) struct Directory(File);

    impl Directory {
        pub(in crate::services) fn open(path: &Path, private: bool) -> io::Result<Self> {
            let path = std::path::absolute(path)?;
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "service root must be a named directory",
                ));
            };
            let parent = Self(
                OpenOptions::new()
                    .read(true)
                    .custom_flags(OPEN_DIRECTORY)
                    .open(parent)?,
            );
            let file = parent.open_at(name.as_bytes(), OPEN_DIRECTORY, 0)?;
            if private {
                Self::managed(file)
            } else {
                Ok(Self(file))
            }
        }

        fn managed(file: File) -> io::Result<Self> {
            if file.metadata()?.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "writable service directory",
                ));
            }
            Ok(Self(file))
        }

        pub(in crate::services) fn child(&self, name: &str) -> io::Result<Self> {
            Self::managed(self.open_at(name, OPEN_DIRECTORY, 0)?)
        }

        fn open_at(
            &self,
            name: impl AsRef<[u8]>,
            flags: libc::c_int,
            mode: libc::mode_t,
        ) -> io::Result<File> {
            let name = c_name(name)?;
            // SAFETY: self and name keep the descriptor and NUL-terminated name live.
            let fd = unsafe { libc::openat(self.0.as_raw_fd(), name.as_ptr(), flags, mode) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: openat returned a new descriptor owned by this function.
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        pub(in crate::services) fn identity(&self) -> io::Result<Identity> {
            file_identity(&self.0)
        }

        pub(in crate::services) fn entries(&self) -> io::Result<Vec<OsString>> {
            // Opening "." gives this stream an independent file position.
            let fd = self.open_at(".", OPEN_DIRECTORY, 0)?.into_raw_fd();
            // SAFETY: fd is a valid directory descriptor, consumed on success.
            let stream = unsafe { libc::fdopendir(fd) };
            if stream.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: fdopendir failed without consuming fd.
                unsafe { libc::close(fd) };
                return Err(error);
            }
            struct Stream(*mut libc::DIR);
            impl Drop for Stream {
                fn drop(&mut self) {
                    // SAFETY: the stream was opened successfully and has one owner.
                    unsafe { libc::closedir(self.0) };
                }
            }
            let stream = Stream(stream);
            let mut entries = Vec::new();
            loop {
                // SAFETY: readdir uses stream exclusively; d_name lives until
                // the next readdir, and its bytes are copied in this iteration.
                unsafe {
                    *errno() = 0;
                    let entry = libc::readdir(stream.0);
                    if entry.is_null() {
                        return match *errno() {
                            0 => Ok(entries),
                            code => Err(io::Error::from_raw_os_error(code)),
                        };
                    }
                    let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
                    if name != b"." && name != b".." {
                        entries.push(OsString::from_vec(name.to_vec()));
                    }
                }
            }
        }

        pub(in crate::services) fn kind(&self, name: &str) -> io::Result<Kind> {
            let name = c_name(name)?;
            let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: operands are live and fstatat initializes info on success.
            check(unsafe {
                libc::fstatat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    info.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            })?;
            Ok(match unsafe { info.assume_init() }.st_mode & libc::S_IFMT {
                libc::S_IFDIR => Kind::Directory,
                libc::S_IFREG => Kind::File,
                libc::S_IFLNK => Kind::Link,
                _ => Kind::Other,
            })
        }

        pub(in crate::services) fn read(&self, name: &str) -> io::Result<File> {
            self.open_at(
                name,
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0,
            )
        }

        pub(in crate::services) fn create_dir(&self, name: &str) -> io::Result<()> {
            let name = c_name(name)?;
            // SAFETY: self and name keep the descriptor and NUL-terminated name live.
            check(unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) })
        }

        pub(in crate::services) fn create_file(&self, name: &str) -> io::Result<File> {
            self.open_at(
                name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        }

        pub(in crate::services) fn install(
            &self,
            temp: &str,
            name: &str,
            replace: bool,
        ) -> io::Result<()> {
            let temp = c_name(temp)?;
            let name = c_name(name)?;
            let fd = self.0.as_raw_fd();
            // SAFETY: names and the shared parent descriptor remain live.
            check(unsafe {
                if replace {
                    libc::renameat(fd, temp.as_ptr(), fd, name.as_ptr())
                } else {
                    libc::linkat(fd, temp.as_ptr(), fd, name.as_ptr(), 0)
                }
            })
        }

        pub(in crate::services) fn remove(&self, name: &str) -> io::Result<()> {
            let name = c_name(name)?;
            // SAFETY: self and name keep the descriptor and NUL-terminated name live.
            check(unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) })
        }

        pub(in crate::services) fn sync(&self) {
            let _ = self.0.sync_all();
        }
    }

    fn c_name(name: impl AsRef<[u8]>) -> io::Result<CString> {
        CString::new(name.as_ref()).map_err(io::Error::other)
    }

    fn check(result: libc::c_int) -> io::Result<()> {
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    use libc::___errno as errno;
    #[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
    use libc::__errno as errno;
    #[cfg(any(
        target_os = "linux",
        target_os = "hurd",
        target_os = "redox",
        target_os = "emscripten"
    ))]
    use libc::__errno_location as errno;
    #[cfg(target_os = "dragonfly")]
    use libc::__errno_location as errno;
    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    use libc::__error as errno;

    pub(in crate::services) fn file_identity(file: &File) -> io::Result<Identity> {
        let metadata = file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use nexcab_platform::paths::{DirectoryPolicy, ensure_directory, windows_acl};
    use std::fs::{self, OpenOptions};
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use std::path::PathBuf;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        GetFileInformationByHandle,
    };

    pub(in crate::services) struct Directory {
        path: PathBuf,
        handle: File,
        _ancestors: Vec<File>,
    }

    impl Directory {
        pub(in crate::services) fn open(path: &Path, _private: bool) -> io::Result<Self> {
            let ancestors = windows_acl::ancestors(path).map_err(io::Error::other)?;
            Self::pin(path.to_owned(), ancestors)
        }

        fn pin(path: PathBuf, _ancestors: Vec<File>) -> io::Result<Self> {
            // Holding the handle without FILE_SHARE_DELETE pins the path.
            let handle = windows_acl::pin(&path, DirectoryPolicy::NotGroupOrWorldWritable)?;
            Ok(Self {
                path,
                handle,
                _ancestors,
            })
        }

        pub(in crate::services) fn child(&self, name: &str) -> io::Result<Self> {
            Self::pin(self.path.join(name), Vec::new())
        }

        pub(in crate::services) fn identity(&self) -> io::Result<Identity> {
            file_identity(&self.handle)
        }

        pub(in crate::services) fn entries(&self) -> io::Result<Vec<OsString>> {
            fs::read_dir(&self.path)?
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect()
        }

        pub(in crate::services) fn kind(&self, name: &str) -> io::Result<Kind> {
            let metadata = fs::symlink_metadata(self.path.join(name))?;
            Ok(
                if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    Kind::Link
                } else if metadata.is_dir() {
                    Kind::Directory
                } else if metadata.is_file() {
                    Kind::File
                } else {
                    Kind::Other
                },
            )
        }

        pub(in crate::services) fn read(&self, name: &str) -> io::Result<File> {
            OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.path.join(name))
        }

        pub(in crate::services) fn create_dir(&self, name: &str) -> io::Result<()> {
            ensure_directory(
                &self.path.join(name),
                DirectoryPolicy::NotGroupOrWorldWritable,
            )
            .map_err(io::Error::other)
        }

        pub(in crate::services) fn create_file(&self, name: &str) -> io::Result<File> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(self.path.join(name))
        }

        pub(in crate::services) fn install(
            &self,
            temp: &str,
            name: &str,
            replace: bool,
        ) -> io::Result<()> {
            if replace {
                fs::rename(self.path.join(temp), self.path.join(name))
            } else {
                fs::hard_link(self.path.join(temp), self.path.join(name))
            }
        }

        pub(in crate::services) fn remove(&self, name: &str) -> io::Result<()> {
            fs::remove_file(self.path.join(name))
        }

        pub(in crate::services) fn sync(&self) {}
    }

    pub(in crate::services) fn file_identity(file: &File) -> io::Result<Identity> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: file keeps the handle live and info is writable.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsafe service file",
            ));
        }
        let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok((u64::from(info.dwVolumeSerialNumber), index))
    }
}

pub(in crate::services) use native::{Directory, file_identity};
