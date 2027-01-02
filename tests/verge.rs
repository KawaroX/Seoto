//! Command-line tests. The only privileged case is opt-in on a disposable
//! Linux runner, in a private network namespace, with a synthetic helper.
use std::process::Command;

const EXE: &str = env!("CARGO_BIN_EXE_seoto");

#[test]
fn never_infer_an_action_or_ignore_mistyped_flags() {
    for tail in [
        &[][..],
        &["remove"],
        &["install", "--sevric"],
        &["restore", "--dir", "relative"],
        &["install", "--dir"],
        &["restore", "--service", "--service"],
        &["check", "--service", "--verge"],
    ] {
        let result = Command::new(EXE).arg("verge").args(tail).output().unwrap();
        assert!(!result.status.success(), "{tail:?}");
    }
    let result = Command::new(EXE)
        .args(["verge", "--help"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    for name in ["install", "restore", "--dir", "--service"] {
        assert!(help.contains(name));
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "disposable Linux CI namespace with a root-owned fixture only"]
fn service_approval_and_rollback() {
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // The directory is new and root-owned. Never look up the real app.
    let path = PathBuf::from(format!(
        "/root/seoto temporary alpha {}",
        std::process::id()
    ));
    fs::create_dir(&path).unwrap();
    let fixture = Fixture(path);
    let root = &fixture.0;
    let app = root.join("Test App");
    fs::create_dir(&app).unwrap();
    let exe = root.join("seoto");
    fs::copy(EXE, &exe).unwrap();
    let digest = Command::new("/usr/bin/sha256sum")
        .arg("seoto")
        .current_dir(root)
        .output()
        .unwrap();
    assert!(digest.status.success());
    fs::write(root.join("seoto.sha256"), digest.stdout).unwrap();
    let alpha = app.join("verge-mihomo-alpha");
    let stable = app.join("verge-mihomo");
    let helper = app.join("clash-verge-service-install");
    let backup = app.join(".seoto-verge/alpha.original");
    let receipt = app.join(".seoto-verge/receipt.json");
    let approved = app.join("approved");
    fs::write(&alpha, b"first alpha").unwrap();
    fs::write(&stable, b"stable").unwrap();
    fs::set_permissions(&alpha, fs::Permissions::from_mode(0o751)).unwrap();
    fs::write(
        &helper,
        r#"#!/bin/sh
set -eu
test "$#" = 9
test "$1" = "--prepare-install"
test "$2" = "--core-only"
test "$3" = "--gid"
test "$4" = "4242"
test "$5" = "--prompt"
test "$7" = "--core"
test "$8" = "verge-mihomo-alpha"
test "$9" = "$PWD/verge-mihomo-alpha"
if test -f reject; then exit 3; fi
/bin/cp "$9" approved
"#,
    )
    .unwrap();
    let run = |action: &str, pass: bool| {
        let output = Command::new(&exe)
            .args(["verge", action, "--service", "--dir"])
            .arg(&app)
            .env_clear()
            .env("PATH", "/nonexistent")
            .env("SUDO_GID", "4242")
            .current_dir(&app)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            pass,
            "{action}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read(&stable).unwrap(), b"stable");
        assert!(!app.join(".seoto-verge/busy").exists());
    };
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o777)).unwrap();
    run("install", false);
    assert!(!backup.exists());
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    run("check", true);
    assert!(!backup.exists() && !approved.exists());
    fs::write(app.join("reject"), b"reject").unwrap();
    run("install", false);
    assert_eq!(fs::read(&alpha).unwrap(), b"first alpha");
    assert_eq!(
        fs::metadata(&alpha).unwrap().permissions().mode() & 0o777,
        0o751
    );
    assert!(!backup.exists() && !receipt.exists());
    fs::remove_file(app.join("reject")).unwrap();
    run("install", true);
    assert_eq!(fs::read(&backup).unwrap(), b"first alpha");
    let installed = fs::read(&exe).unwrap();
    assert_eq!(fs::read(&approved).unwrap(), installed);
    let active = fs::read(&receipt).unwrap();
    fs::write(app.join("reject"), b"reject").unwrap();
    run("restore", false);
    assert_eq!(fs::read(&alpha).unwrap(), installed);
    assert_eq!(fs::read(&receipt).unwrap(), active);
    fs::remove_file(app.join("reject")).unwrap();
    fs::write(&backup, b"modified").unwrap();
    run("restore", false);
    assert_eq!(fs::read(&alpha).unwrap(), installed);
    fs::write(&backup, b"first alpha").unwrap();
    run("restore", true);
    assert_eq!(fs::read(&alpha).unwrap(), b"first alpha");
    assert_eq!(fs::read(&approved).unwrap(), b"first alpha");
}
