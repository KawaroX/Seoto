use crate::win_fs::{Folder, open_file};
use anyhow::{Result, bail, ensure};
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

const DIRECTORY: &str = ".seoto-providers";
pub(super) struct Cache(Folder);

fn component(name: &std::ffi::OsStr) -> Result<()> {
    let s = name.to_str().unwrap_or_default();
    ensure!(
        !s.is_empty() && !s.ends_with(['.', ' ']) && !s.contains([':', '\\', '/']),
        "invalid provider path component"
    );
    Ok(())
}

impl Cache {
    pub fn new(root: &Path) -> Result<Self> {
        let root = if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        };
        Ok(Self(Folder::open(root)?))
    }

    pub fn read(&self, path: &Path, limit: u64) -> Result<Option<(Vec<u8>, SystemTime)>> {
        let mut pins = Vec::new();
        let mut full = self.0.path.clone();
        let mut parts = path.components().peekable();
        while let Some(item) = parts.next() {
            let name = match item {
                Component::Normal(name) => name,
                Component::CurDir => continue,
                _ => bail!("provider path must stay inside the profile directory"),
            };
            component(name)?;
            full.push(name);
            if parts.peek().is_some() {
                match Folder::open(&full) {
                    Ok(pin) => pins.push(pin),
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e.into()),
                }
                continue;
            }
            let file = match open_file(&full) {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let m = file.metadata()?;
            ensure!(m.len() <= limit, "provider exceeds size limit");
            let mut bytes = Vec::with_capacity(m.len() as usize);
            file.take(limit + 1).read_to_end(&mut bytes)?;
            ensure!(bytes.len() as u64 <= limit, "provider exceeds size limit");
            return Ok(Some((bytes, m.modified()?)));
        }
        bail!("missing provider file name")
    }

    pub fn read_cached(&self, key: &str, limit: u64) -> Result<Option<(Vec<u8>, SystemTime)>> {
        component(key.as_ref())?;
        self.read(&Path::new(DIRECTORY).join(key), limit)
    }

    pub fn stage(&self, key: &str, contents: &[u8]) -> Result<Pending> {
        component(key.as_ref())?;
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let path = self.0.path.join(DIRECTORY);
        match fs::create_dir(&path) {
            Ok(()) => (),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        let folder = Folder::open(&path)?;
        let temp = path.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let pending = Pending {
            _dir: folder,
            temp: Some(temp),
            dest: path.join(key),
        };
        file.write_all(contents)?;
        file.sync_data()?;
        Ok(pending)
    }
}

pub(super) struct Pending {
    _dir: Folder,
    temp: Option<PathBuf>,
    dest: PathBuf,
}

impl Pending {
    pub fn commit(mut self) -> Result<()> {
        fs::rename(self.temp.as_ref().unwrap(), &self.dest)?;
        self.temp = None;
        Ok(())
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(path) = self.temp.take() {
            let _ = fs::remove_file(path);
        }
    }
}
