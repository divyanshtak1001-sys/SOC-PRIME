#!/usr/bin/env python3
"""Build a source-complete Windows ZIP without workstation secrets or caches."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import sys
import tempfile
import zipfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.build_windows_sensor_zip import COLLECTOR_SYNC_MAP

ROOT = Path(__file__).resolve().parent.parent
OUT_ZIP = ROOT / "SOC-Prime-Windows-Install.zip"
OUT_SHA = ROOT / "SOC-Prime-Windows-Install.zip.sha256"
TOP_DIR = "SOC-Prime-Windows-Install"

EXCLUDED_NAMES = {
    ".git",
    ".venv",
    ".venv-win",
    ".certs",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".coverage",
    ".qodo",
    ".agents",
    ".soc-prime",
    "node_modules",
    "dist",
    ".tmp-test",
    "logs",
    "uploads",
    "__pycache__",
}
EXCLUDED_FILES = {
    ".env",
    "soc_prime.db",
    "MediaCreationTool.exe",
    "Pasted image.png",
    "SOC-Prime-Windows-Sensor.zip",
    "SOC-Prime-Windows-Sensor.zip.sha256",
    "SOC-Prime-Windows-Install.zip",
    "SOC-Prime-Windows-Install.zip.sha256",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ignore_runtime_files(directory: str, names: list[str]) -> set[str]:
    ignored = {
        name
        for name in names
        if name in EXCLUDED_NAMES
        or name in EXCLUDED_FILES
        or (name.startswith(".env.") and name != ".env.example")
        or name.endswith((".db", ".sqlite", ".sqlite3", ".log", ".evtx", ".key", ".pem", ".crt"))
    }
    if Path(directory) == ROOT:
        ignored.update(name for name in names if name.startswith("SOC-Prime-Windows-"))
    return ignored


def normalize_batch_files(root: Path) -> None:
    for path in root.rglob("*.bat"):
        raw = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        path.write_bytes(raw.replace(b"\n", b"\r\n"))


def build_package(output_zip: Path = OUT_ZIP, output_sha: Path = OUT_SHA) -> Path:
    for source_name, destination in COLLECTOR_SYNC_MAP.items():
        source = ROOT / "collector" / source_name
        target = ROOT / "packaging" / "windows-sensor" / destination
        if not source.is_file():
            raise FileNotFoundError(f"Missing collector source file: {source}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    with tempfile.TemporaryDirectory() as temporary:
        stage = Path(temporary) / TOP_DIR
        shutil.copytree(ROOT, stage, ignore=ignore_runtime_files)
        normalize_batch_files(stage)

        files = sorted(path for path in stage.rglob("*") if path.is_file())
        manifest = [
            f"{sha256_file(path)}  {path.relative_to(stage).as_posix()}" for path in files
        ]
        (stage / "SHA256SUMS.txt").write_text("\n".join(manifest) + "\n", encoding="utf-8")

        output_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(p for p in stage.rglob("*") if p.is_file()):
                archive_name = f"{TOP_DIR}/{path.relative_to(stage).as_posix()}"
                info = zipfile.ZipInfo(archive_name, date_time=(2026, 12, 1, 0, 0, 0))
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)

    output_sha.write_text(f"{sha256_file(output_zip)}  {output_zip.name}\n", encoding="utf-8")
    os.chmod(output_zip, 0o644)
    return output_zip


if __name__ == "__main__":
    package = build_package()
    print(f"Built: {package} ({package.stat().st_size} bytes)")
    print(f"SHA256: {sha256_file(package)}")
