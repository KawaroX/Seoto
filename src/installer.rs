//! The explicit "seoto verge" subcommand runs before the proxy runtime.
//! Python and native installs share the same backup and receipt formats.
mod files;
mod platform;

use anyhow::{Context, Result, bail, ensure};
use files::{Transaction, current, digest, present, small};
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
};

#[cfg(windows)]
const ALPHA: &str = "verge-mihomo-alpha.exe";
#[cfg(not(windows))]
const ALPHA: &str = "verge-mihomo-alpha";
#[cfg(windows)]
const STABLE: &str = "verge-mihomo.exe";
#[cfg(not(windows))]
const STABLE: &str = "verge-mihomo";
const USAGE: &str = "seoto verge <install|restore|check> [--service] [--dir ABSOLUTE_PATH]
  install    Back up the existing mihomo Alpha core and install this copy of Seoto
  restore    Restore the first backup without touching stable mihomo
  check      Check installation prerequisites without replacing any files
  --service  Also update the core used by the Clash Verge Rev service
  --dir      Directory containing both bundled cores
Switch to stable mihomo and quit Clash Verge Rev before making changes.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Install,
    Restore,
    Check,
}

struct Request {
    action: Action,
    service: bool,
    dir: Option<PathBuf>,
}
impl Request {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Option<Self>> {
        let action = match args.next().as_deref().and_then(|s| s.to_str()) {
            Some("install") => Action::Install,
            Some("restore") => Action::Restore,
            Some("check") => Action::Check,
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(None);
            }
            _ => bail!(USAGE),
        };
        let mut service = false;
        let mut dir = None;
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--service") if !service => service = true,
                Some("--dir") if dir.is_none() => {
                    let path = PathBuf::from(args.next().context("--dir needs an absolute path")?);
                    ensure!(path.is_absolute(), "--dir needs an absolute path");
                    dir = Some(path);
                }
                _ => bail!(USAGE),
            }
        }
        Ok(Some(Self {
            action,
            service,
            dir,
        }))
    }
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> Result<()> {
    let Some(request) = Request::parse(args)? else {
        return Ok(());
    };
    let root = platform::locate(request.dir, request.service)?;
    let state = platform::state(&root)?;
    let exe = env::current_exe()?;
    let alpha = root.join(ALPHA);
    let stable = root.join(STABLE);
    ensure!(
        exe != alpha && exe != stable,
        "run the installer from the extracted Seoto package"
    );
    let mut helper = if request.service {
        Some(platform::Service::new(&root)?)
    } else {
        None
    };
    let package = if request.action != Action::Restore {
        let pinned = verify_package(&exe)?;
        #[cfg(target_os = "macos")]
        platform::mac_profile(&exe)?;
        Some(pinned)
    } else {
        None
    };
    let write = request.action != Action::Check;
    platform::prepare_state(&state, request.service, request.action == Action::Install)?;
    if request.action == Action::Restore {
        ensure!(present(&state)?, "no previous installation to restore");
    }
    let _lock = if write {
        Some(files::Lock::acquire(&state)?)
    } else {
        None
    };
    let backup = state.join(if cfg!(target_os = "macos") {
        "verge-mihomo-alpha.backup"
    } else {
        "alpha.original"
    });
    let before = digest(&alpha)?;
    let stable_digest = digest(&stable)?;
    let saved = current(&backup)?;
    #[cfg(target_os = "macos")]
    if saved.is_some() {
        platform::owned(&backup)?;
    }
    let record = History::load(
        &state,
        saved.as_deref(),
        &before,
        &stable_digest,
        request.service,
    )?;
    let (source, new) = if request.action == Action::Restore {
        (
            &backup,
            saved
                .as_deref()
                .context("no original Alpha backup found")?
                .to_owned(),
        )
    } else {
        let new = package.context("missing package")?;
        ensure!(
            saved.is_some() || new != before,
            "Alpha already contains Seoto and no original backup was found"
        );
        (&exe, new)
    };
    #[cfg(windows)]
    let driver = Driver::check(&root, &exe, request.service, request.action)?;
    if !write {
        println!(
            "Ready to install Seoto as {}. No files changed.",
            alpha.display()
        );
        return Ok(());
    }
    let mut next = record.data.clone();
    next.active.clone_from(&new);
    #[cfg(windows)]
    if request.action == Action::Restore {
        next.driver_created = false;
    }
    Transaction::run(|tx| {
        if saved.is_none() {
            tx.copy(&alpha, &backup, None, &before, true)?
        }
        #[cfg(windows)]
        if request.action == Action::Install {
            driver.install(tx, &mut next, request.service)?;
        }
        record.save(tx, &state, &next)?;
        tx.copy(source, &alpha, Some(&before), &new, true)?;
        ensure!(
            digest(&stable)? == stable_digest
                && digest(&backup)? == record.data.original
                && digest(&alpha)? == new,
            "core files changed during the operation"
        );
        if let Some(service) = &mut helper {
            service.apply()?
        }
        Ok(())
    })?;
    #[cfg(windows)]
    if request.action == Action::Restore && record.data.driver_created {
        driver.cleanup()?;
    }
    match request.action {
        Action::Install => println!("Seoto installed. Reopen Clash Verge Rev and select Alpha."),
        Action::Restore => println!("Original Alpha core restored. Reopen Clash Verge Rev."),
        Action::Check => unreachable!(),
    }
    println!("Backup: {}", backup.display());
    Ok(())
}

fn verify_package(exe: &Path) -> Result<String> {
    let name = if cfg!(windows) { "seoto.exe" } else { "seoto" };
    let manifest = small(&exe.with_file_name("seoto.sha256"))
        .context("run this command from the complete, extracted Seoto package")?;
    let actual = digest(exe)?;
    let mut fields = std::str::from_utf8(&manifest)?.split_ascii_whitespace();
    ensure!(
        fields.next() == Some(actual.as_str())
            && fields.next() == Some(name)
            && fields.next().is_none(),
        "Seoto does not match the packaged executable"
    );
    Ok(actual)
}

#[derive(Clone, Serialize, Deserialize)]
struct Receipt {
    original: String,
    stable: String,
    active: String,
    service: bool,
    #[serde(default)]
    driver_created: bool,
}

struct History {
    data: Receipt,
    raw: Option<Vec<u8>>,
    #[cfg(target_os = "macos")]
    original_missing: bool,
    #[cfg(target_os = "macos")]
    stable_missing: bool,
}

fn optional(path: &Path) -> Result<Option<Vec<u8>>> {
    if !present(path)? {
        return Ok(None);
    }
    #[cfg(target_os = "macos")]
    platform::owned(path)?;
    Ok(Some(small(path)?))
}

impl History {
    fn load(
        state: &Path,
        saved: Option<&str>,
        active: &str,
        stable: &str,
        service: bool,
    ) -> Result<Self> {
        let new = || Receipt {
            original: saved.unwrap_or(active).into(),
            stable: stable.into(),
            active: active.into(),
            service,
            driver_created: false,
        };
        #[cfg(target_os = "macos")]
        {
            let original = optional(&state.join("original.sha256"))?;
            let previous_stable = optional(&state.join("stable.sha256"))?;
            let raw = optional(&state.join("installed.sha256"))?;
            if let Some(digest) = &original {
                ensure!(
                    saved == Some(std::str::from_utf8(digest)?.trim()),
                    "the original Alpha backup is missing or changed"
                );
            } else {
                ensure!(
                    raw.is_none() && previous_stable.is_none() && saved.is_none_or(|s| s == active),
                    "incomplete Alpha backup"
                );
            }
            if let Some(digest) = &previous_stable {
                ensure!(
                    std::str::from_utf8(digest)?.trim() == stable,
                    "Clash Verge Rev was upgraded. Preserving the new installation"
                );
            }
            let prior = raw
                .as_deref()
                .map(std::str::from_utf8)
                .transpose()?
                .map(str::trim);
            ensure!(
                saved.is_none() || saved == Some(active) || prior == Some(active),
                "another program replaced Alpha"
            );
            Ok(Self {
                data: new(),
                raw,
                original_missing: original.is_none(),
                stable_missing: previous_stable.is_none(),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let raw = optional(&state.join("receipt.json"))?;
            let data = if let Some(bytes) = &raw {
                let old: Receipt = serde_json::from_slice(bytes)?;
                ensure!(
                    Some(old.original.as_str()) == saved,
                    "the original Alpha backup is missing or changed"
                );
                ensure!(
                    old.stable == stable,
                    "Clash Verge Rev was upgraded. Preserving the new installation"
                );
                ensure!(old.active == active, "another program replaced Alpha");
                ensure!(
                    old.service == service,
                    "use the same --service setting as the original install"
                );
                old
            } else {
                ensure!(
                    saved.is_none_or(|s| s == active),
                    "a different Alpha backup already exists"
                );
                new()
            };
            Ok(Self { data, raw })
        }
    }
    fn save(&self, tx: &mut Transaction, state: &Path, next: &Receipt) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            if self.original_missing {
                tx.record(
                    &state.join("original.sha256"),
                    None,
                    format!("{}\n", next.original).as_bytes(),
                )?;
            }
            if self.stable_missing {
                tx.record(
                    &state.join("stable.sha256"),
                    None,
                    format!("{}\n", next.stable).as_bytes(),
                )?;
            }
            tx.record(
                &state.join("installed.sha256"),
                self.raw.as_deref(),
                format!("{}\n", next.active).as_bytes(),
            )
        }
        #[cfg(not(target_os = "macos"))]
        tx.record(
            &state.join("receipt.json"),
            self.raw.as_deref(),
            &serde_json::to_vec(next)?,
        )
    }
}

#[cfg(windows)]
struct Driver {
    file: PathBuf,
    source: PathBuf,
    existing: bool,
}
#[cfg(windows)]
impl Driver {
    const EXPECTED: &'static str =
        "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
    fn check(root: &Path, exe: &Path, service: bool, action: Action) -> Result<Self> {
        let file = platform::driver(root, service)?;
        let existing = current(&file)?;
        ensure!(
            existing.as_deref().is_none_or(|s| s == Self::EXPECTED),
            "unknown Wintun library in destination"
        );
        let source = exe.with_file_name("wintun.dll");
        if action != Action::Restore {
            ensure!(
                digest(&source)? == Self::EXPECTED,
                "expected the bundled Wintun library"
            );
        }
        Ok(Self {
            file,
            source,
            existing: existing.is_some(),
        })
    }
    fn install(&self, tx: &mut Transaction, data: &mut Receipt, service: bool) -> Result<()> {
        if !self.existing {
            let dir = self.file.parent().context("invalid Wintun path")?;
            if !present(dir)? {
                files::mkdir(dir)?;
            }
            platform::trusted(dir, service)?;
            tx.copy(&self.source, &self.file, None, Self::EXPECTED, false)?;
            data.driver_created = true;
        }
        Ok(())
    }
    fn cleanup(&self) -> Result<()> {
        if self.existing && digest(&self.file)? == Self::EXPECTED {
            std::fs::remove_file(&self.file)
                .context("Alpha restored but the versioned Wintun library is still in use")?;
        }
        Ok(())
    }
}
