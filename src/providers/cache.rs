//! Open each provider path component relative to the previous descriptor.
//! A profile may read its own cache, but never choose an arbitrary write
//! destination. Only hashed files in a private Seoto directory are replaced.
use anyhow::{Context, Result, bail, ensure};
use std::{
    ffi::{CString, OsStr},
    fs::{File, OpenOptions},
    io::{Error, ErrorKind, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::{Component, Path},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

const DIRECTORY: &str = ".seoto-providers";

pub(super) struct Cache {
    root: File,
}

fn open(dir: &File, name: &OsStr, mode: i32) -> std::io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: dir is live, name is NUL-terminated and openat returns a new
    // owned descriptor on success. No directory component can be a symlink.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            mode | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

impl Cache {
    pub fn new(root: &Path) -> Result<Self> {
        let path = if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        };
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        Ok(Self { root })
    }

    pub fn read(&self, path: &Path, limit: u64) -> Result<Option<(Vec<u8>, SystemTime)>> {
        ensure!(
            path.components()
                .all(|part| matches!(part, Component::CurDir | Component::Normal(_))),
            "provider path must stay under the profile directory"
        );
        let mut dir = self.root.try_clone()?;
        let mut parts = path
            .components()
            .filter_map(|part| {
                if let Component::Normal(s) = part {
                    Some(s)
                } else {
                    None
                }
            })
            .peekable();
        while let Some(name) = parts.next() {
            let last = parts.peek().is_none();
            let mode = libc::O_RDONLY | if last { 0 } else { libc::O_DIRECTORY };
            let f = match open(&dir, name, mode) {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(_) => bail!("cannot open provider path"),
            };
            if !last {
                dir = f;
                continue;
            }
            let meta = f.metadata()?;
            ensure!(
                meta.is_file() && meta.len() <= limit,
                "provider is not a regular file or exceeds size limit"
            );
            let mut data = Vec::with_capacity(meta.len() as usize);
            f.take(limit + 1).read_to_end(&mut data)?;
            ensure!(data.len() as u64 <= limit, "provider exceeds size limit");
            return Ok(Some((data, meta.modified()?)));
        }
        bail!("missing provider path")
    }

    pub fn read_cached(&self, key: &str, limit: u64) -> Result<Option<(Vec<u8>, SystemTime)>> {
        self.read(&Path::new(DIRECTORY).join(key), limit)
    }

    pub fn stage(&self, key: &str, contents: &[u8]) -> Result<Pending> {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let name = CString::new(DIRECTORY)?;
        // SAFETY: directory is a live descriptor and name is a single fixed component.
        let created = unsafe { libc::mkdirat(self.root.as_raw_fd(), name.as_ptr(), 0o700) };
        if created < 0 && Error::last_os_error().kind() != ErrorKind::AlreadyExists {
            bail!("cannot create provider cache");
        }
        let folder = open(
            &self.root,
            OsStr::new(DIRECTORY),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let metadata = folder.metadata()?;
        ensure!(
            metadata.mode() & 0o077 == 0 && metadata.uid() == unsafe { libc::geteuid() },
            "insecure provider cache permissions"
        );
        let temp = format!(
            ".tmp-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let mut file = open(
            &folder,
            OsStr::new(&temp),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        let pending = Pending {
            dir: folder,
            temp: Some(CString::new(temp)?),
            dest: CString::new(key)?,
        };
        file.write_all(contents)?;
        file.sync_data()?;
        Ok(pending)
    }
}

pub(super) struct Pending {
    dir: File,
    temp: Option<CString>,
    dest: CString,
}
impl Pending {
    pub fn commit(mut self) -> Result<()> {
        let temp = self.temp.as_ref().context("missing pending cache")?;
        let dir = self.dir.as_raw_fd();
        // SAFETY: names are single components in the pinned cache directory.
        if unsafe { libc::renameat(dir, temp.as_ptr(), dir, self.dest.as_ptr()) } < 0 {
            bail!("cannot publish provider cache")
        }
        self.temp = None;
        Ok(())
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(temp) = &self.temp {
            // SAFETY: unlinkat removes only the pending entry, never its target.
            unsafe {
                libc::unlinkat(self.dir.as_raw_fd(), temp.as_ptr(), 0);
            }
        }
    }
}
