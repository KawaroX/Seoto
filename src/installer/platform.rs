//! Platform paths and the approved-copy protocol used by Clash Verge Rev.
use super::{ALPHA, STABLE, files};
use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use std::fs;
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(target_os = "macos")]
const MAC_APP: &str = "/Applications/Clash Verge.app/Contents/MacOS";

#[cfg(unix)]
fn uid() -> u32 {
    // SAFETY: geteuid takes no pointers.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "macos")]
pub(super) fn owned(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    ensure!(
        fs::symlink_metadata(path)?.uid() == uid(),
        "the file is not owned by the current account: {}",
        path.display()
    );
    Ok(())
}

pub(super) fn locate(requested: Option<PathBuf>, service: bool) -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    let defaults = vec![PathBuf::from(MAC_APP)];
    #[cfg(target_os = "linux")]
    let defaults = ["/usr/bin", "/usr/local/bin", "/opt/clash-verge"]
        .map(PathBuf::from)
        .to_vec();
    #[cfg(windows)]
    let defaults = ["ProgramFiles", "LOCALAPPDATA"]
        .into_iter()
        .filter_map(env::var_os)
        .map(|p| PathBuf::from(p).join("Clash Verge"))
        .collect::<Vec<_>>();
    let paths = requested.map(|p| vec![p]).unwrap_or(defaults);
    let mut found = paths
        .into_iter()
        .filter(|p| p.join(ALPHA).is_file() && p.join(STABLE).is_file());
    let root = found.next().context(
        "cannot find both bundled Clash Verge Rev cores. Specify their directory with --dir",
    )?;
    ensure!(
        found.next().is_none(),
        "multiple installations found. Specify one with --dir"
    );
    trusted(&root, service)?;
    #[cfg(target_os = "macos")]
    {
        ensure!(
            uid() != 0,
            "run this command as your desktop user without sudo"
        );
        ensure!(
            !service || root == Path::new(MAC_APP),
            "service mode requires the standard Clash Verge.app location"
        );
        owned(&root.join(ALPHA))?;
    }
    Ok(root)
}

pub(super) fn trusted(path: &Path, service: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    let system = uid() == 0 || service;
    #[cfg(not(target_os = "linux"))]
    let system = false;
    files::directory(path, system)?;
    #[cfg(windows)]
    if service {
        let base = program_files()?;
        ensure!(
            path.starts_with(&base) && path != base,
            "service mode requires installation under Program Files"
        );
    }
    #[cfg(target_os = "macos")]
    let _ = service;
    Ok(())
}

#[cfg(windows)]
fn program_files() -> Result<PathBuf> {
    let base = PathBuf::from(env::var_os("ProgramFiles").context("missing ProgramFiles")?);
    files::directory(&base, false)?;
    Ok(base)
}

pub(super) fn state(root: &Path) -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let _ = root;
        let home = PathBuf::from(env::var_os("HOME").context("missing HOME")?);
        ensure!(home.is_absolute(), "expected an absolute HOME");
        Ok(home.join("Library/Application Support/Seoto/Verge"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(root.join(".seoto-verge"))
    }
}

pub(super) fn prepare_state(path: &Path, service: bool, create: bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = service;
        let parent = path.parent().context("invalid state path")?;
        if !files::present(parent)? {
            if !create {
                return Ok(());
            }
            files::directory(
                parent
                    .parent()
                    .context("invalid application support path")?,
                false,
            )?;
            files::mkdir(parent)?;
        }
        files::directory(parent, false)?;
        owned(parent)?;
        ensure!(
            fs::metadata(parent)?.mode() & 0o022 == 0,
            "unsafe Seoto state directory"
        );
    }
    if !files::present(path)? {
        if !create {
            return Ok(());
        }
        files::mkdir(path)?;
    }
    trusted(path, service)?;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        owned(path)?;
        ensure!(
            fs::metadata(path)?.mode() & 0o077 == 0,
            "backup directory must be private"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn mac_profile(exe: &Path) -> Result<()> {
    ensure!(
        Command::new("/usr/bin/codesign")
            .arg("--verify")
            .arg(exe)
            .status()?
            .success(),
        "invalid Seoto signature"
    );
    ensure!(
        Command::new(exe)
            .args(["--verge", "-t"])
            .status()?
            .success(),
        "Clash Verge Rev profile validation failed"
    );
    Ok(())
}

pub(super) struct Service {
    helper: PathBuf,
    expected: String,
    command: Command,
}
impl Service {
    pub(super) fn new(root: &Path) -> Result<Self> {
        #[cfg(target_os = "macos")]
        let helper = Path::new(MAC_APP)
            .parent()
            .unwrap()
            .join("Resources/resources/clash-verge-service-install");
        #[cfg(target_os = "linux")]
        let helper = root.join("clash-verge-service-install");
        #[cfg(windows)]
        let helper = root.join("resources/clash-verge-service-install.exe");
        trusted(helper.parent().context("invalid service path")?, true)?;
        let expected =
            files::digest(&helper).context("cannot read the Clash Verge Rev service installer")?;
        #[cfg(target_os = "macos")]
        {
            let requirement = r#"=anchor apple generic and identifier "io.github.clash-verge-rev.clash-verge-rev-service-ipc" and certificate leaf[subject.OU] = "JPH3Z7PPBB""#;
            ensure!(
                Command::new("/usr/bin/codesign")
                    .args(["--verify", "-R", requirement])
                    .arg(&helper)
                    .status()?
                    .success(),
                "Clash Verge Rev installer signature check failed"
            );
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&helper)?;
            ensure!(
                m.uid() == 0 && m.mode() & 0o022 == 0 && m.mode() & 0o111 != 0,
                "untrusted service installer"
            );
        }
        #[cfg(windows)]
        {
            let shell = PathBuf::from(env::var_os("SystemRoot").context("missing SystemRoot")?)
                .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
            ensure!(shell.is_absolute(), "invalid system path");
            let result=Command::new(shell).args(["-NonInteractive","-NoProfile","-Command",
                "$s=Get-AuthenticodeSignature -LiteralPath $env:SEOTO_HELPER; if($s.Status -ne 'Valid'){exit 1}"])
                .env("SEOTO_HELPER",&helper).status()?;
            ensure!(
                result.success(),
                "Clash Verge Rev installer signature check failed"
            );
        }
        let mut command = Command::new(&helper);
        command.args(["--prepare-install", "--core-only"]);
        #[cfg(unix)]
        {
            // SAFETY: getgid takes no pointers.
            let gid = unsafe { libc::getgid() };
            #[cfg(target_os = "linux")]
            let gid = env::var("SUDO_GID")
                .ok()
                .map(|s| s.parse::<u32>())
                .transpose()?
                .unwrap_or(gid);
            command.arg("--gid").arg(gid.to_string());
        }
        command
            .args([
                "--prompt",
                "Update the approved Clash Verge Rev Alpha core",
                "--core",
                ALPHA,
            ])
            .arg(root.join(ALPHA));
        Ok(Self {
            helper,
            expected,
            command,
        })
    }
    pub(super) fn apply(&mut self) -> Result<()> {
        ensure!(
            files::digest(&self.helper)? == self.expected,
            "service helper changed during installation"
        );
        ensure!(
            self.command
                .status()
                .context("cannot launch the service installer")?
                .success(),
            "service update failed or was cancelled. Check the service copy before using Alpha"
        );
        Ok(())
    }
}

#[cfg(windows)]
pub(super) fn driver(root: &Path, service: bool) -> Result<PathBuf> {
    let dir = if service {
        program_files()?.join("Seoto")
    } else {
        root.to_owned()
    };
    if files::present(&dir)? {
        trusted(&dir, service)?
    }
    Ok(dir.join("seoto-wintun-0.14.1.dll"))
}
