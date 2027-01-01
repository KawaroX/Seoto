//! Paths accepted from a profile are relative to its directory. Open
//! reparse points themselves and pin traversed directories against rename.
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const REPARSE: u32 = 0x400;
const OPEN_REPARSE: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;

pub(crate) struct Folder {
    pub(crate) path: PathBuf,
    _pin: File,
}

impl Folder {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let pin = OpenOptions::new()
            .read(true)
            .share_mode(3) // Allow readers and writers but not replacement of the directory.
            .custom_flags(OPEN_REPARSE | BACKUP_SEMANTICS)
            .open(path)?;
        let m = pin.metadata()?;
        if !m.is_dir() || m.file_attributes() & REPARSE != 0 {
            return Err(io::Error::other(
                "expected a directory without reparse points",
            ));
        }
        Ok(Self {
            path: path.to_owned(),
            _pin: pin,
        })
    }
}

pub(crate) fn open_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.file_attributes() & REPARSE != 0 {
        return Err(io::Error::other(
            "expected a regular file without reparse points",
        ));
    }
    Ok(file)
}
