#!/usr/bin/env python3
"""Reversible Clash Verge Rev Alpha installation for Linux and Windows."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

WIN = os.name == "nt"
EXT = ".exe" if WIN else ""
HERE = Path(__file__).resolve().parent
ALPHA = "verge-mihomo-alpha" + EXT
STABLE = "verge-mihomo" + EXT
DRIVER = "seoto-wintun-0.14.1.dll"
DLL_HASH = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def data(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and path.absolute() == path.resolve()
            and not (getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
            f"Expected a regular, unlinked file at {path}")
    return path.read_bytes()


def digest(value):
    return sha256(value).hexdigest()


def current(path):
    try:
        return data(path)
    except FileNotFoundError:
        return None


def write(path, payload, previous, executable=False):
    """Replace only the expected bytes. Never truncate a running executable."""
    require(path.parent.resolve() == path.parent, "Redirected destination directory")
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            out.write(payload)
            out.flush()
            if not WIN:
                os.fchmod(out.fileno(), 0o755 if executable else 0o600)
            os.fsync(out.fileno())
        require(data(tmp) == payload, "Incomplete staging write")
        require(current(path) == previous, f"Concurrent change to {path}")
        if previous is None:
            os.link(tmp, path)
            tmp.unlink()
        else:
            os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def locate(requested):
    if requested is not None:
        choices = [requested.absolute()]
    elif WIN:
        choices = [Path(os.environ[v]) / "Clash Verge" for v in ("ProgramFiles", "LOCALAPPDATA")
                   if v in os.environ]
    else:
        choices = [Path("/usr/bin"), Path("/usr/local/bin"), Path("/opt/clash-verge")]
    found = [path for path in choices if (path / ALPHA).is_file() and (path / STABLE).is_file()]
    require(len(found) == 1, "Specify the directory containing both Verge cores with --dir")
    root = found[0]
    require(root.is_absolute() and root == root.resolve(), "Refusing redirected install directory")
    return root


def trusted_directory(path, service):
    require(path.absolute() == path.resolve(), "Redirected installation directory")
    if WIN:
        if service:
            program_files = Path(os.environ["ProgramFiles"]).resolve()
            require(program_files in path.parents, "Service staging requires a Program Files installation")
        return
    if os.geteuid() == 0 or service:
        for item in (path, *path.parents):
            st = item.stat()
            require(st.st_uid == 0 and st.st_mode & 0o022 == 0, "Untrusted system install directory")


def service_args(root, target):
    helper = (root / "resources" if WIN else root) / ("clash-verge-service-install" + EXT)
    trusted_directory(helper.parent, True)
    require(data(helper), "Missing Verge service installer")
    if WIN:
        # Never run an unrelated installer from the working directory or PATH.
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        script = ("$s=Get-AuthenticodeSignature -LiteralPath $env:SEOTO_HELPER; "
                  "if($s.Status -ne 'Valid'){exit 1}")
        subprocess.run([str(powershell), "-NonInteractive", "-NoProfile", "-Command", script],
                       env=dict(os.environ, SEOTO_HELPER=str(helper)), check=True)
    else:
        st = helper.stat()
        require(st.st_uid == 0 and not st.st_mode & 0o022 and os.access(helper, os.X_OK),
                "The Verge service helper must be installed by the system package")
    args = [str(helper), "--prepare-install", "--core-only"]
    if not WIN:
        args.extend(["--gid", str(int(os.environ.get("SUDO_GID", os.getgid())))])
    return args + ["--prompt", "Update the approved Clash Verge Alpha core", "--core", ALPHA, str(target)]


def stage(root, source, action, service=False):
    target = root / ALPHA
    state = root / ".seoto-verge"
    backup = state / "alpha.original"
    receipt = state / "receipt.json"
    previous = data(target)
    original_hash = digest(previous)
    stable = digest(data(root / STABLE))
    require(previous and stable != digest(b""), "Empty Verge executable")
    if state.exists():
        trusted_directory(state, service)
    before = current(receipt)
    saved = current(backup)
    if before is not None:
        record = json.loads(before)
        require(saved and digest(saved) == record["original"], "Alpha backup is missing or changed")
        require(record["stable"] == stable, "Verge has been upgraded, preserve the new installation")
        require(original_hash == record["active"], "Alpha was replaced by another program")
        require(record["service"] == service, "Use the original --service setting")
    else:
        require(saved in (None, previous), "A different backup exists")
        record = dict(original=original_hash, stable=stable, service=service)
    if action == "restore":
        require(before and saved, "No recorded installation to restore")
        candidate = saved
    else:
        filename = "seoto" + EXT
        candidate = data(source / filename)
        require(data(source / "seoto.sha256").decode("ascii").split() == [digest(candidate), filename],
                "Binary does not match the package checksum")
        require(bool(candidate) and (saved is not None or candidate != previous),
                "No original Alpha to back up")
    command = service_args(root, target) if service else None
    driver = None
    if WIN:
        location = Path(os.environ["ProgramFiles"]) / "Seoto" if service else root
        driver = location / DRIVER
        if location.exists():
            trusted_directory(location, service)
        old_driver = current(driver)
        require(old_driver is None or digest(old_driver) == DLL_HASH, "Unrecognized versioned driver")
        if action != "restore":
            blob = data(source / "wintun.dll")
            require(digest(blob) == DLL_HASH, "Wrong Wintun library")
    if action == "check":
        print("Verified package and Alpha entry", target, digest(candidate))
        return
    state.mkdir(mode=0o700, exist_ok=True)
    trusted_directory(state, service)
    lock = state / "busy"
    lock.mkdir()
    changed = []
    try:
        if saved is None:
            write(backup, previous, None)
        if driver and action == "install" and old_driver is None:
            driver.parent.mkdir(exist_ok=True)
            trusted_directory(driver.parent, service)
            write(driver, blob, None)
            changed.append((driver, None, blob, False))
            record["driver_created"] = True
        if previous != candidate:
            write(target, candidate, previous, True)
            changed.append((target, previous, candidate, True))
        record["active"] = digest(candidate)
        update = json.dumps(record, sort_keys=True).encode()
        write(receipt, update, before)
        changed.append((receipt, before, update, False))
        require(data(target) == candidate, "Installed file changed unexpectedly")
        if command:
            subprocess.run(command, check=True)
    except BaseException:
        for path, previous_bytes, expected, executable in reversed(changed):
            if previous_bytes is None:
                require(current(path) == expected, "Rollback stopped due to a concurrent change")
                path.unlink()
            else:
                write(path, previous_bytes, expected, executable)
        raise
    finally:
        lock.rmdir()
    if action == "restore" and driver and record.get("driver_created") and old_driver:
        # Only remove the versioned file installed here. The original
        # application driver and the OS driver store are never modified.
        if current(driver) == old_driver:
            driver.unlink()
    print("Restored" if action == "restore" else "Installed", target, digest(candidate))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=["check","install","restore"])
    ap.add_argument("--dir", type=Path, help="directory containing both stock Verge executables")
    ap.add_argument("--service", action="store_true", help="stage Alpha with Verge's official service helper")
    args = ap.parse_args()
    require(WIN or sys.platform == "linux", "Use verge_install.py on macOS")
    root = locate(args.dir)
    trusted_directory(root, args.service)
    stage(root, HERE, args.action, args.service)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Verge installation stopped: {error}")
