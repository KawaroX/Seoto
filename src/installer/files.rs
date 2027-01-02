//! Only the explicit "verge" command uses these filesystem operations.
//! Stage on the destination volume. Keep the old inode until the official
//! service helper succeeds, and never undo another program's update.
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

pub(super) fn directory(path: &Path, system: bool) -> Result<()> {
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
        "expected an absolute installation path"
    );
    for part in path.ancestors() {
        #[cfg(windows)]
        if !part.is_absolute() {
            continue;
        }
        let m = fs::symlink_metadata(part)
            .with_context(|| format!("cannot inspect {}", part.display()))?;
        ensure!(
            m.is_dir(),
            "refusing redirected directory {}",
            part.display()
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let _ = system;
            ensure!(
                m.file_attributes() & 0x400 == 0,
                "refusing directory reparse point"
            );
        }
        #[cfg(unix)]
        if system {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                m.uid() == 0 && m.mode() & 0o022 == 0,
                "untrusted system directory {}",
                part.display()
            );
        }
    }
    Ok(())
}

pub(super) fn mkdir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("cannot create {}", path.display()))
}

fn open(path: &Path) -> Result<File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let f = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let m = f.metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1,
            "expected a regular file without hard links"
        );
        f
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let f = crate::win_fs::open_file(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: f owns the live handle, info is writable for this call.
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(info.nNumberOfLinks == 1, "refusing hard-linked file");
        f
    };
    Ok(file)
}

pub(super) fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(!m.is_symlink(), "refusing link {}", path.display());
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn small(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .take(16_385)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16_384, "invalid installation record");
    Ok(bytes)
}

pub(super) fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub(super) fn digest(path: &Path) -> Result<String> {
    let mut input = open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hash = Sha256::new();
    ensure!(
        io::copy(&mut input, &mut hash)? > 0,
        "empty file {}",
        path.display()
    );
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) fn current(path: &Path) -> Result<Option<String>> {
    if present(path)? {
        Ok(Some(digest(path)?))
    } else {
        Ok(None)
    }
}

pub(super) struct Lock(PathBuf);
impl Lock {
    pub(super) fn acquire(state: &Path) -> Result<Self> {
        let path = state.join("busy");
        mkdir(&path).context("another Alpha update may be in progress")?;
        Ok(Self(path))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

struct Change {
    target: PathBuf,
    dir: PathBuf,
    old: Option<String>,
    written: String,
    replaced: bool,
    preserve: bool,
}
impl Change {
    fn prepare(
        path: &Path,
        old: Option<&str>,
        new: &str,
        index: usize,
        executable: bool,
        input: &mut dyn Read,
    ) -> Result<Self> {
        let dir = path
            .parent()
            .context("missing destination directory")?
            .join(format!(".seoto-stage-{}-{index}", std::process::id()));
        mkdir(&dir)?;
        let change = Self {
            target: path.to_owned(),
            dir,
            old: old.map(str::to_owned),
            written: new.to_owned(),
            replaced: false,
            preserve: false,
        };
        let tmp = change.dir.join("next");
        let mut out = File::create_new(&tmp)?;
        io::copy(input, &mut out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(if executable {
                0o755
            } else {
                0o600
            }))?;
        }
        #[cfg(windows)]
        let _ = executable;
        out.sync_all()?;
        drop(out);
        ensure!(digest(&tmp)? == new, "incomplete staged file");
        Ok(change)
    }

    fn commit(&mut self) -> Result<()> {
        let next = self.dir.join("next");
        ensure!(
            current(&self.target)? == self.old,
            "destination changed while staging"
        );
        if self.old.is_some() {
            fs::hard_link(&self.target, self.dir.join("old"))?;
            fs::rename(next, &self.target)?;
        } else {
            // Atomic no-clobber publication of a new backup or receipt.
            fs::hard_link(&next, &self.target)?;
            self.replaced = true;
            fs::remove_file(next)?;
        }
        self.replaced = true;
        ensure!(
            digest(&self.target)? == self.written,
            "installed file changed"
        );
        Ok(())
    }

    fn undo(&mut self) -> Result<()> {
        if !self.replaced {
            return Ok(());
        }
        self.preserve = true;
        ensure!(
            digest(&self.target)? == self.written,
            "a concurrent change prevented rollback"
        );
        if let Some(expected) = &self.old {
            let old = self.dir.join("old");
            ensure!(digest(&old)? == *expected, "the previous file changed");
            fs::rename(old, &self.target)?;
        } else {
            fs::remove_file(&self.target)?;
        }
        self.preserve = false;
        Ok(())
    }
}
impl Drop for Change {
    fn drop(&mut self) {
        if self.preserve {
            eprintln!(
                "Rollback incomplete. Saved files are in {}",
                self.dir.display()
            );
            return;
        }
        for name in ["next", "old"] {
            let _ = fs::remove_file(self.dir.join(name));
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

#[derive(Default)]
pub(super) struct Transaction(Vec<Change>);
impl Transaction {
    fn replace(
        &mut self,
        path: &Path,
        old: Option<&str>,
        new: &str,
        exec: bool,
        input: &mut dyn Read,
    ) -> Result<()> {
        if old == Some(new) {
            return Ok(());
        }
        let change = Change::prepare(path, old, new, self.0.len(), exec, input)?;
        self.0.push(change);
        self.0.last_mut().unwrap().commit()
    }

    pub(super) fn copy(
        &mut self,
        from: &Path,
        to: &Path,
        old: Option<&str>,
        new: &str,
        exec: bool,
    ) -> Result<()> {
        self.replace(to, old, new, exec, &mut open(from)?)
    }

    pub(super) fn record(
        &mut self,
        path: &Path,
        old: Option<&[u8]>,
        mut data: &[u8],
    ) -> Result<()> {
        self.replace(
            path,
            old.map(hash).as_deref(),
            &hash(data),
            false,
            &mut data,
        )
    }

    pub(super) fn run(f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let mut changes = Self::default();
        if let Err(error) = f(&mut changes) {
            let mut incomplete = false;
            for change in changes.0.iter_mut().rev() {
                if let Err(e) = change.undo() {
                    incomplete = true;
                    eprintln!("Unable to restore {}. {e:#}", change.target.display());
                }
            }
            if incomplete {
                bail!("update failed and rollback was incomplete. {error:#}")
            }
            return Err(error);
        }
        Ok(())
    }
}
