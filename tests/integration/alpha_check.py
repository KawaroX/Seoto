"""Run the release binary through a disposable Alpha installation and rollback."""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from smoke import require

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))


def check(exe):
    with tempfile.TemporaryDirectory(prefix="seoto-stage-") as tmp:
        root = Path(tmp).resolve()
        ext = ".exe" if os.name == "nt" else ""
        app = root / "app"
        source = root / "unpacked"
        app.mkdir()
        source.mkdir()
        stable = app / ("verge-mihomo" + ext)
        alpha = app / ("verge-mihomo-alpha" + ext)
        stable.write_bytes(b"stable")
        alpha.write_bytes(b"previous")
        packaged = source / ("seoto" + ext)
        shutil.copy2(exe, packaged)
        sha = hashlib.sha256(packaged.read_bytes()).hexdigest()
        (source / "seoto.sha256").write_text(sha + "  " + packaged.name + "\n")
        if os.name == "nt":
            shutil.copy2(exe.with_name("wintun.dll"), source / "wintun.dll")
        if sys.platform == "darwin":
            import verge_install as mac

            state = root / "Library/Application Support/Seoto/Verge"
            config = (
                root
                / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"
            )
            config.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / "example.yaml", config)

            def action(command):
                with (
                    patch.multiple(
                        mac,
                        ALPHA=alpha,
                        HERE=source,
                        STATE=state,
                        BACKUP=state / mac.BACKUP.name,
                        CHECKSUM=state / mac.CHECKSUM.name,
                        RECEIPT=state / mac.RECEIPT.name,
                    ),
                    patch.dict(os.environ, HOME=str(root)),
                    patch.object(sys, "argv", ["verge_install.py", command]),
                ):
                    mac.main()
        else:
            import verge_desktop as desktop

            def action(command):
                desktop.stage(app, source, command)

        def native(command, success=True):
            # No interpreter or helper on PATH. The macOS profile and state are
            # confined to the temporary home, never the developer's profile.
            env = dict(os.environ, HOME=str(root), PATH=str(source))
            result = subprocess.run(
                [str(packaged), "verge", command, "--dir", str(app)],
                cwd=root,
                env=env,
                timeout=120,
                capture_output=True,
                text=True,
            )
            require(
                (result.returncode == 0) == success,
                f"native {command}: {result.returncode} {result.stderr[:450]}",
            )
            require(stable.read_bytes() == b"stable", "stable core changed")

        native("check")
        require(alpha.read_bytes() == b"previous", "native check wrote to Alpha")
        native("restore", False)
        manifest = source / "seoto.sha256"
        valid = manifest.read_bytes()
        manifest.write_bytes(b"invalid")
        native("install", False)
        manifest.write_bytes(valid)
        require(alpha.read_bytes() == b"previous", "bad package overwrote Alpha")
        native("install")
        native("install")
        require(hashlib.sha256(alpha.read_bytes()).hexdigest() == sha, "wrong native installation")
        alpha.write_bytes(b"replaced by another application")
        native("restore", False)
        require(alpha.read_bytes() == b"replaced by another application", "overwrote third-party Alpha")
        shutil.copy2(packaged, alpha)
        native("restore")
        require(alpha.read_bytes() == b"previous", "native restore lost the original")
        require(not (app / "seoto-wintun-0.14.1.dll").exists(), "driver not restored")
        print(
            "PASS native check, integrity, repeated install, concurrent change and restore", flush=True
        )

        action("check")
        require(alpha.read_bytes() == b"previous", "check changed the original")
        action("install")
        require(hashlib.sha256(alpha.read_bytes()).hexdigest() == sha, "installed different bytes")
        # A non-native spelling only validates through compatibility mode.
        profile = root / "compat.yaml"
        profile.write_text(
            'ipv6: false\ntun: {enable: true, stack: system, auto-route: false, dns-hijack: []}\nrules: ["MATCH,DIRECT"]\n'
        )
        subprocess.run([str(alpha), "-t", "-d", str(root), "-f", str(profile)], check=True)
        native("restore")
        require(alpha.read_bytes() == b"previous", "native restore of Python install failed")
        native("install")
        action("restore")
        print("PASS native and Python backups work in both directions", flush=True)
        require(
            alpha.read_bytes() == b"previous" and stable.read_bytes() == b"stable", "rollback failed"
        )
        require(not (app / "seoto-wintun-0.14.1.dll").exists(), "left a driver in the app")
        print("PASS binary install, basename compatibility, validation and restore")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
