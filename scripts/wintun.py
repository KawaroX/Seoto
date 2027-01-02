"""Acquire the signed Wintun redistributable for the Windows amd64 archive."""
import hashlib
import io
from pathlib import Path
import sys
import urllib.request
import zipfile

URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
ARCHIVE = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
DRIVER = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"


def fetch(directory):
    with urllib.request.urlopen(URL, timeout=45) as response:
        data = response.read(10 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != ARCHIVE:
        raise ValueError("unexpected Wintun release archive")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        dll = archive.read("wintun/bin/amd64/wintun.dll")
        if hashlib.sha256(dll).hexdigest() != DRIVER:
            raise ValueError("unexpected Wintun library")
        (directory / "wintun.dll").write_bytes(dll)
        (directory / "WINTUN-LICENSE.txt").write_bytes(archive.read("wintun/LICENSE.txt"))


if __name__ == "__main__":
    fetch(Path(sys.argv[1]))
