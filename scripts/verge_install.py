#!/usr/bin/env python3
"""Stage or restore this Mac's existing Clash Verge Alpha entry only.
Never invoke with sudo. Restart through Verge after changing the entry.
"""
import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ALPHA = Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha")
STATE = Path.home() / "Library/Application Support/Seoto/Verge"
BACKUP = STATE / "verge-mihomo-alpha.backup"
CHECKSUM = STATE / "original.sha256"
RECEIPT = STATE / "installed.sha256"


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def require(ok, message="Ownership or checksum mismatch. Refusing to overwrite files."):
    if not ok:
        raise SystemExit(message)


def identity(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid())
    return info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_size


def receipt(path=None):
    path = RECEIPT if path is None else path
    token = identity(path)
    data = path.read_bytes() if token else None
    require(identity(path) == token)
    return token, data


def write_receipt(data, before, cleanup):
    folder = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir=RECEIPT.parent)))
    temp, saved = folder / "next", folder / "previous"
    if before[0]:
        os.link(RECEIPT, saved, follow_symlinks=False)
        require(receipt(saved) == before)
    with temp.open("xb") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    written = identity(temp), data
    require(receipt() == before)
    os.replace(temp, RECEIPT)

    def undo():
        require(receipt(saved) == before and receipt() == written)
        if before[0]:
            os.replace(saved, RECEIPT)
        else:
            RECEIPT.unlink()

    return written, undo


def put(source, destination, expected, current):
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as out:
        temp = Path(out.name)
        with source.open("rb") as f:
            shutil.copyfileobj(f, out)
        out.flush()
        os.fchmod(out.fileno(), 0o755)
        os.fsync(out.fileno())
    try:
        require(digest(temp) == expected)
        token = identity(temp)
        if current:
            require(not destination.is_symlink() and digest(destination) == current)
            os.replace(temp,destination)
        else:
            os.link(temp,destination)
        require(digest(destination)==expected)
        return token
    finally:
        temp.unlink(missing_ok=True)


def stage(action, candidate, current, new, before, installer):
    changed = current != new
    written, undo_receipt = before, None
    with ExitStack() as cleanup:
        if changed:
            original = identity(ALPHA)
            require(original is not None)
            if installer:
                # Keep the old inode until approval completes. Restoring it needs
                # no extra space for a second copy and preserves its permissions.
                parent = RECEIPT.parent if RECEIPT.parent.stat().st_dev == original[0] else ALPHA.parent
                folder = cleanup.enter_context(tempfile.TemporaryDirectory(dir=parent))
                saved = Path(folder) / "previous"
                os.link(ALPHA, saved, follow_symlinks=False)
                require(identity(saved) == original and digest(saved) == current)
            if action != "restore":
                written, undo_receipt = write_receipt((new + "\n").encode(), before, cleanup)
            try:
                staged = put(candidate, ALPHA, new, current)
            except BaseException:
                if (undo_receipt and identity(ALPHA) == original
                        and digest(ALPHA) == current and receipt() == written):
                    undo_receipt()
                raise
        if not installer:
            return
        try:
            subprocess.run(installer, check=True)
        except BaseException:
            print("Service approval failed. Verify the service's separate core copy before restarting.",
                  file=sys.stderr)
            if changed:
                try:
                    # A concurrent update to either file invalidates the pair,
                    # even when it installed the same bytes under a new inode.
                    require(identity(saved) == original and digest(saved) == current)
                    require(identity(ALPHA) == staged and digest(ALPHA) == new)
                    require(receipt() == written and identity(ALPHA) == staged)
                    os.replace(saved, ALPHA)
                    if undo_receipt:
                        undo_receipt()
                except (OSError, SystemExit):
                    print("Automatic rollback unsafe or incomplete. Check Alpha and the receipt.",
                          file=sys.stderr)
                else:
                    print("Restored the previous Alpha entry and receipt.", file=sys.stderr)
            raise


def service_command(action):
    installer = ALPHA.parents[1] / "Resources/resources/clash-verge-service-install"
    require(installer.is_file() and installer.resolve() == installer,
            "Clash Verge service installer not found. No files changed.")
    subprocess.run(["/usr/bin/codesign", "--verify", "-R",
                    '=anchor apple generic and identifier "io.github.clash-verge-rev.clash-verge-rev-service-ipc" '
                    'and certificate leaf[subject.OU] = "JPH3Z7PPBB"', str(installer)], check=True)
    prompt = "Clash Verge 恢复原 Alpha 内核" if action == "restore" else "Clash Verge 安装 Seoto 到 Alpha 内核"
    return [str(installer), "--prepare-install", "--core-only", "--gid", str(os.getgid()),
            "--prompt", prompt, "--core", ALPHA.name, str(ALPHA)]


def original_checksum(current, create):
    # The first installation is the backup boundary. Don't guess the identity
    # of a user's previous Alpha and never adopt new bytes over an old backup.
    if not STATE.exists():
        if not create:
            return None
        STATE.mkdir(mode=0o700, parents=True)
    info = STATE.lstat()
    require(STATE.resolve() == STATE and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "Backup directory must be private and owned by the current user.")
    saved = identity(BACKUP)
    checksum = identity(CHECKSUM)
    if not saved and not checksum:
        require(identity(RECEIPT) is None, "Backup is missing. Refusing to replace Alpha.")
        if not create:
            return None
        put(ALPHA, BACKUP, current, None)
        saved = identity(BACKUP)
    require(saved is not None, "Original Alpha backup is missing.")
    original = digest(BACKUP)
    if not checksum:
        require(create and identity(RECEIPT) is None and current == original,
                "Incomplete backup. Check the original Alpha before continuing.")
        with CHECKSUM.open("xb") as out:
            out.write((original + "\n").encode("ascii"))
            out.flush()
            os.fsync(out.fileno())
    require(identity(BACKUP) == saved and receipt(CHECKSUM)[1].strip() == original.encode(),
            "Backup changed. Refusing to install or restore.")
    return original


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "install", "restore"])
    parser.add_argument("--binary", type=Path, help="use a local Seoto binary instead of the bundled build")
    parser.add_argument("--sha256", help="expected SHA-256 of the Seoto executable")
    parser.add_argument("--service", action="store_true", help="also use the signed Verge Rev service installer")
    args = parser.parse_args()
    action = args.action
    require(sys.platform == "darwin" and os.geteuid() != 0,
            "This tool is for macOS. Run as your desktop user without sudo.")
    require(ALPHA.is_file() and ALPHA.resolve() == ALPHA and identity(ALPHA),
            "Expected the existing Alpha entry in /Applications/Clash Verge.app.")
    installer = service_command(action) if args.service else None
    current = digest(ALPHA)
    if action != "restore":
        local = HERE / "seoto"
        candidate = args.binary or (local if local.is_file() else HERE.parent / "target/compact/seoto")
        candidate = candidate.absolute()
        require(candidate.is_file() and not candidate.is_symlink() and identity(candidate),
                "Missing Seoto. Extract the complete archive or pass --binary.")
        new = digest(candidate)
        if not args.binary and candidate == local:
            manifest = HERE / "seoto.sha256"
            if manifest.is_file():
                require(manifest.read_text(encoding="ascii").split() == [new, "seoto"],
                        "The executable does not match the bundled checksum.")
        if args.sha256:
            require(args.sha256.lower() == new, "Incorrect binary checksum.")
        subprocess.run(["/usr/bin/codesign", "--verify", str(candidate)], check=True)
        version = subprocess.check_output([str(candidate), "--version"], text=True).strip()
        require(version.startswith("seoto "), "Unexpected executable version.")
        subprocess.run([str(candidate), "--verge", "-t"], check=True)
        require(digest(candidate) == new)
        print("Verified", version, new)
    original = original_checksum(current, action == "install")
    before = receipt()
    previous = (before[1] or b"").decode("ascii").strip()
    require(original is None or current in (original, previous),
            "Another application changed Alpha. The installed core and backup were left alone.")
    if action == "check":
        print("Alpha", current, "No files changed.")
        return
    require(original is not None, "No backup available. Alpha was not changed.")
    if action == "restore":
        candidate, new = BACKUP, original
    stage(action, candidate, current, new, before, installer)
    require(digest(ALPHA) == new)
    print("Original backup:", BACKUP)
    print("Alpha is now", "the original core" if new == original else "Seoto", new)
    print("Restart Clash Verge Rev and select the Alpha core.")


if __name__ == "__main__":
    main()
