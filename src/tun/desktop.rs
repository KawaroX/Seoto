//! Platform-specific operations for Linux tun and Windows Wintun.
use anyhow::{Context, Result, ensure};
use std::net::Ipv4Addr;

pub(super) fn create(
    mut builder: tun_rs::DeviceBuilder,
    requested: &str,
) -> Result<tun_rs::AsyncDevice> {
    let name = if requested.is_empty() {
        "Seoto"
    } else {
        requested
    };
    ensure!(
        meow_common::outbound_iface::interface_index(name)?.is_none(),
        "refusing to reuse an existing network adapter"
    );
    builder = builder.name(name);
    #[cfg(windows)]
    {
        // Do not let the Windows loader search the profile directory or PATH.
        // Hold a non-shareable-for-write handle through WintunCreateAdapter.
        use sha2::{Digest, Sha256};
        use std::os::windows::fs::OpenOptionsExt;
        let core = std::env::current_exe()?;
        // Verge service installation stages only the executable. A separate
        // versioned driver under Program Files leaves its own DLL untouched.
        let service_dll = std::env::var_os("ProgramFiles")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|dir| dir.join("Seoto").join("seoto-wintun-0.14.1.dll"));
        let dll = [
            Some(core.with_file_name("seoto-wintun-0.14.1.dll")),
            service_dll,
            Some(core.with_file_name("wintun.dll")),
        ]
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .context("no compatible Wintun 0.14.1 driver found")?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&dll)
            .context("missing Wintun 0.14.1 next to the Seoto executable")?;
        let mut digest = Sha256::new();
        ensure!(
            file.metadata()?.len() == 427552,
            "unexpected Wintun file size"
        );
        std::io::copy(&mut file, &mut digest)?;
        ensure!(
            format!("{:x}", digest.finalize())
                == "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
            "expected the signed amd64 Wintun 0.14.1 driver"
        );
        builder = builder.wintun_file(dll.to_str().context("invalid DLL path")?.to_owned());
        let result = builder
            .build_async()
            .context("cannot create Wintun adapter");
        drop(file);
        result
    }
    #[cfg(target_os = "linux")]
    {
        builder
            .build_async()
            .context("cannot create /dev/net/tun adapter")
    }
}

pub(super) fn publish_dns(device: &tun_rs::AsyncDevice, peer: Ipv4Addr) -> Result<()> {
    #[cfg(windows)]
    device.set_dns_servers(&[peer.into()])?;
    #[cfg(target_os = "linux")]
    {
        // Only configure a per-link resolver when systemd-resolved is active.
        // The link and its DNS settings disappear together, including on crash.
        // On other hosts hijack port 53 in the tunnel; never rewrite resolv.conf.
        if std::path::Path::new("/run/systemd/resolve/io.systemd.Resolve").exists() {
            let index = device.if_index()?.to_string();
            for (action, arg) in [("dns", peer.to_string()), ("domain", "~.".to_owned())] {
                let status = std::process::Command::new("/usr/bin/resolvectl")
                    .args([action, &index, &arg])
                    .status()?;
                ensure!(status.success(), "cannot publish systemd-resolved link DNS");
            }
        }
    }
    Ok(())
}

// The listener lives across bursts and is polled only when the OS signals
// a routing event. There is no timer while idle or with auto-route off.
pub(super) async fn changed_network(
    listener: &mut Option<route_manager::AsyncRouteListener>,
) -> Result<()> {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    listener.listen().await?;
    let deadline = tokio::time::sleep(std::time::Duration::from_millis(180));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            biased;
            _ = &mut deadline => return Ok(()),
            event = listener.listen() => { event?; }
        }
    }
}
