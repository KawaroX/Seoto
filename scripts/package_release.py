#!/usr/bin/env python3
"""Package only verified executables and an explicit allowlist of public files."""
import argparse
from collections import defaultdict
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("darwin-arm64", "darwin-amd64", "linux-amd64", "linux-arm64", "windows-amd64")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check_arch(data, platform):
    if platform.startswith("darwin"):
        assert data[:4] == bytes.fromhex("cffaedfe")
        arch = struct.unpack_from("<I", data, 4)[0]
        assert arch == (0x100000c if platform.endswith("arm64") else 0x1000007)
    elif platform.startswith("linux"):
        assert data[:6] == b"\x7fELF\x02\x01"
        assert struct.unpack_from("<H", data, 18)[0] == (183 if platform.endswith("arm64") else 62)
    else:
        assert data[:2] == b"MZ"
        pe = struct.unpack_from("<I", data, 60)[0]
        assert data[pe:pe+6] == b"PE\x00\x00\x64\x86"
    if b"seoto" not in data:
        raise ValueError("Wrong product")


def third_party(metadata):
    # Include the lockfile's full dependency set, even for packages that
    # are only linked by a subset of our targets. No local absolute paths.
    texts = defaultdict(list)
    heading = ["Seoto — third-party software", "",
               "This inventory covers the pinned workspace across build targets. "
               "Some dependencies are only used during builds or on specific platforms.", ""]
    for name in ["vendor/LICENSE", "vendor/crates/meow-lwip/COPYING",
                 "vendor/crates/meow-wireguard/LICENSE",
                 "vendor/crates/meow-anytls/LICENSE", "vendor/shadowsocks/LICENSE"]:
        texts[(ROOT / name).read_text().strip()].append(name)
    for p in sorted(metadata["packages"], key=lambda p: (p["name"],p["version"])):
        if not p["source"]:
            continue
        label = f'{p["name"]} {p["version"]}'
        heading.append(f'{label}   {p["license"] or "see package"}   https://crates.io/crates/{p["name"]}/{p["version"]}')
        root = Path(p["manifest_path"]).parent
        files = [x for x in root.iterdir() if x.name.upper().startswith(
            ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"))]
        for extra in ["deps/boringssl/LICENSE", "aws-lc/LICENSE", "zstd/LICENSE"]:
            if (root / extra).is_file():
                files.append(root / extra)
        for path in sorted(files):
            if path.is_file() and not path.is_symlink():
                content = path.read_text(encoding="utf-8",errors="replace").strip()
                if content:
                    texts[content].append(f"{label} / {path.relative_to(root)}")
    for text, labels in texts.items():
        heading.extend(["", "=" * 72, *labels, "", text])
    return ("\n".join(heading) + "\n").encode()


def archive(out, version, target, exe, notices):
    windows = target.startswith("windows")
    binary = "seoto.exe" if windows else "seoto"
    if exe.is_symlink() or not exe.is_file():
        raise ValueError("Expected a regular executable")
    data = exe.read_bytes()
    check_arch(data, target)
    if target.startswith("darwin") and sys.platform == "darwin":
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(exe)], check=True)
    files = {binary: data, "example.yaml": (ROOT / "example.yaml").read_bytes(),
             "LICENSE": (ROOT / "LICENSE").read_bytes(),
             "README.md": (ROOT / "README.md").read_bytes(),
             "README.zh-CN.md": (ROOT / "README.zh-CN.md").read_bytes(),
             "THIRD_PARTY_NOTICES.txt": notices,
             "seoto.sha256": f"{sha(data)}  {binary}\n".encode()}
    if target.startswith("darwin"):
        files["verge_install.py"] = (ROOT / "scripts/verge_install.py").read_bytes()
    else:
        files["verge_desktop.py"] = (ROOT / "scripts/verge_desktop.py").read_bytes()
    if windows:
        from wintun import DRIVER
        driver = exe.with_name("wintun.dll").read_bytes()
        if sha(driver) != DRIVER:
            raise ValueError("unverified Wintun driver")
        files["wintun.dll"] = driver
        files["WINTUN-LICENSE.txt"] = exe.with_name("WINTUN-LICENSE.txt").read_bytes()
    base = f"seoto-v{version}-{target}"
    path = out / (base + (".zip" if windows else ".tar.gz"))
    for name, payload in files.items():
        if str(Path.home()).encode() in payload or b"BEGIN PRIVATE KEY-----" in payload:
            raise ValueError(f"Local path or key in {name}")
    if windows:
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            for name, payload in files.items():
                z.writestr(zipfile.ZipInfo(f"{base}/{name}"), payload, compress_type=zipfile.ZIP_DEFLATED)
    else:
        with path.open("wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0, filename="") as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for name, payload in files.items():
                    info = tarfile.TarInfo(f"{base}/{name}")
                    info.mode = 0o755 if name == binary else 0o644
                    info.size = len(payload)
                    tar.addfile(info, io.BytesIO(payload))
    return f"{sha(path.read_bytes())}  {path.name}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, default=ROOT / "target/artifacts")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--metadata",type=Path,help="an existing cargo metadata --locked --format-version 1 output")
    parser.add_argument("targets", choices=TARGETS, nargs="+")
    args = parser.parse_args()
    if not __debug__:
        parser.error("archive validation requires assertions")
    meta = json.loads(args.metadata.read_bytes() if args.metadata else subprocess.check_output(
        ["cargo","metadata","--locked","--format-version","1"], cwd=ROOT))
    version = next(p["version"] for p in meta["packages"] if p["id"] == meta["resolve"]["root"])
    notices = third_party(meta)
    args.output.mkdir(exist_ok=True,parents=True)
    checksums = []
    for target in sorted(set(args.targets)):
        exe = args.artifacts / f"seoto-{target}" / ("seoto.exe" if target.startswith("windows") else "seoto")
        checksums.append(archive(args.output,version,target,exe,notices))
    (args.output / "SHA256SUMS").write_text("\n".join(checksums)+"\n", encoding="ascii")
    print("\n".join(checksums))


if __name__ == "__main__":
    main()
