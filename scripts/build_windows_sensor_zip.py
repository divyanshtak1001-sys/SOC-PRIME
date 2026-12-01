#!/usr/bin/env python3
"""Build reproducible SOC-Prime-Windows-Sensor.zip from single-source repo files.

- Syncs collector/windows_collector.ps1 and collector/config.example.json from repo collector/
- Enforces CRLF (\r\n) line endings on all .bat launcher files for Windows cmd.exe compatibility
- Computes SHA256SUMS.txt covering every file inside SOC-Prime-Windows-Sensor/
- Writes SOC-Prime-Windows-Sensor.zip and SOC-Prime-Windows-Sensor.zip.sha256 at repo root
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_SRC = ROOT / "packaging" / "windows-sensor"
COLLECTOR_SRC = ROOT / "collector"
OUT_ZIP = ROOT / "SOC-Prime-Windows-Sensor.zip"
OUT_ZIP_SHA = ROOT / "SOC-Prime-Windows-Sensor.zip.sha256"
TOP_DIR = "SOC-Prime-Windows-Sensor"

# Single source of truth files copied from repo collector/ into packaged collector/
COLLECTOR_SYNC_FILES = [
    "windows_collector.ps1",
    "config.example.json",
]

REQUIRED_PACKAGE_PATHS = [
    "Install-and-Start-SOCPrime.bat",
    "Start-SOCPrime.bat",
    "Stop-SOCPrime.bat",
    "Status-SOCPrime.bat",
    "Uninstall-SOCPrime.bat",
    "installer/common.ps1",
    "installer/setup-wizard.ps1",
    "installer/verify-permissions.ps1",
    "installer/install-sensor.ps1",
    "installer/start-sensor.ps1",
    "installer/stop-sensor.ps1",
    "installer/status-sensor.ps1",
    "installer/repair-sensor.ps1",
    "installer/uninstall-sensor.ps1",
    "collector/windows_collector.ps1",
    "collector/config.example.json",
    "collector/version.json",
    "config/defaults.json",
    "logs/.gitkeep",
    "README-WINDOWS.md",
    "LICENSES.md",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def to_crlf_bytes(raw: bytes) -> bytes:
    normalized = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return normalized.replace(b"\n", b"\r\n")


def build_package(output_zip: Path = OUT_ZIP, output_sha: Path = OUT_ZIP_SHA) -> Path:
    if not PKG_SRC.is_dir():
        raise FileNotFoundError(f"Package template directory missing: {PKG_SRC}")

    # Keep packaging/windows-sensor/collector synced with repo collector/
    pkg_collector_dir = PKG_SRC / "collector"
    pkg_collector_dir.mkdir(parents=True, exist_ok=True)
    for fname in COLLECTOR_SYNC_FILES:
        src = COLLECTOR_SRC / fname
        if not src.is_file():
            raise FileNotFoundError(f"Collector source file missing: {src}")
        shutil.copy2(src, pkg_collector_dir / fname)

    with tempfile.TemporaryDirectory() as tmp_str:
        stage_dir = Path(tmp_str) / TOP_DIR
        shutil.copytree(PKG_SRC, stage_dir)

        for rel in REQUIRED_PACKAGE_PATHS:
            target = stage_dir / rel
            if not target.is_file():
                raise FileNotFoundError(f"Required package file missing: {rel}")

        # Enforce CRLF on all .bat files
        for bat_file in stage_dir.rglob("*.bat"):
            crlf = to_crlf_bytes(bat_file.read_bytes())
            bat_file.write_bytes(crlf)

        # Generate deterministic SHA256SUMS.txt covering all staged files
        manifest_lines: list[str] = []
        staged_files = sorted(
            p for p in stage_dir.rglob("*") if p.is_file() and p.name != "SHA256SUMS.txt"
        )
        for p in staged_files:
            rel_posix = p.relative_to(stage_dir).as_posix()
            manifest_lines.append(f"{sha256_file(p)}  {rel_posix}")

        sums_file = stage_dir / "SHA256SUMS.txt"
        sums_file.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

        # Write deterministic ZIP
        if output_zip.exists():
            output_zip.unlink()

        with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            all_files = sorted(p for p in stage_dir.rglob("*") if p.is_file())
            for p in all_files:
                arcname = f"{TOP_DIR}/{p.relative_to(stage_dir).as_posix()}"
                zinfo = zipfile.ZipInfo(arcname, date_time=(2026, 12, 1, 0, 0, 0))
                zinfo.external_attr = (stat.S_IFREG | 0o644) << 16
                zf.writestr(zinfo, p.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)

    zip_hash = sha256_file(output_zip)
    output_sha.write_text(f"{zip_hash}  {output_zip.name}\n", encoding="utf-8")
    os.chmod(output_zip, 0o644)
    return output_zip


if __name__ == "__main__":
    built = build_package()
    digest = sha256_file(built)
    print(f"Built: {built} ({built.stat().st_size} bytes)")
    print(f"SHA256: {digest}")
