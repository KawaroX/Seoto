//! Preserve the old database as a same-volume hard link until the new
//! engine is published. A failed transaction restores it via atomic rename.
use super::{Kind, stamp};
use crate::{
    geo::FileIdentity,
    win_fs::{Folder, open_file},
};
use anyhow::{Result, ensure};
use std::{
    ffi::CStr,
    fs::{self, File, Metadata, OpenOptions},
    hash::{BuildHasher, RandomState},
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) fn directory(path: &Path) -> Result<Folder> {
    Ok(Folder::open(path)?)
}
pub(super) fn existing(dir: &Folder, name: &CStr) -> Result<Metadata> {
    Ok(open_file(&dir.path.join(name.to_str()?))?.metadata()?)
}
fn identity(path: &Path) -> Option<FileIdentity> {
    open_file(path).ok()?.metadata().ok().map(|m| stamp(&m))
}

pub(super) struct Pending {
    _dir: Arc<Folder>,
    dest: PathBuf,
    temp: PathBuf,
    backup: PathBuf,
    old: FileIdentity,
    pub(super) new: Option<FileIdentity>,
    installed: bool,
    pub(super) committed: bool,
}

impl Pending {
    pub(super) fn new(dir: Arc<Folder>, kind: Kind, old: &Metadata) -> Result<(Self, File)> {
        let key = RandomState::new().hash_one(kind.file());
        let temp = dir.path.join(format!(".seoto-geo-{key:016x}.tmp"));
        let backup = temp.with_extension("bak");
        let dest = dir.path.join(kind.file().to_str()?);
        let f = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&temp)?;
        Ok((
            Self {
                _dir: dir,
                dest,
                temp,
                backup,
                old: stamp(old),
                new: None,
                installed: false,
                committed: false,
            },
            f,
        ))
    }
    pub(super) fn install(&mut self) -> Result<()> {
        ensure!(
            identity(&self.dest) == Some(self.old)
                && self.new.is_some()
                && identity(&self.temp) == self.new,
            "Geo database changed during download"
        );
        fs::hard_link(&self.dest, &self.backup)?;
        ensure!(
            identity(&self.backup) == Some(self.old),
            "Geo backup changed"
        );
        if let Err(e) = fs::rename(&self.temp, &self.dest) {
            let _ = fs::remove_file(&self.backup);
            return Err(e.into());
        }
        self.installed = true;
        ensure!(
            identity(&self.dest) == self.new,
            "Geo installation conflict"
        );
        Ok(())
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.installed {
            let _ = fs::remove_file(&self.temp);
        } else if identity(&self.backup) == Some(self.old) {
            if self.committed {
                let _ = fs::remove_file(&self.backup);
            } else if identity(&self.dest) == self.new {
                let _ = fs::rename(&self.backup, &self.dest);
            }
        }
    }
}
