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

            state = root / "state"
            config = (
                root
                / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"
            )
            config.parent.mkdir(parents=True)
            shutil.copyfile(Path(__file__).resolve().parents[1] / "example.yaml", config)

            def action(command):
                with (
                    patch.multiple(
                        mac,
                        ALPHA=alpha,
                        HERE=source,
                        STATE=state,
                        BACKUP=state / "original",
                        CHECKSUM=state / "checksum",
                        RECEIPT=state / "active",
                    ),
                    patch.dict(os.environ, HOME=str(root)),
                    patch.object(sys, "argv", ["verge_install.py", command]),
                ):
                    mac.main()
        else:
            import verge_desktop as desktop

            def action(command):
                desktop.stage(app, source, command)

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
        action("restore")
        require(
            alpha.read_bytes() == b"previous" and stable.read_bytes() == b"stable", "rollback failed"
        )
        require(not (app / "seoto-wintun-0.14.1.dll").exists(), "left a driver in the app")
        print("PASS binary install, basename compatibility, validation and restore")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
