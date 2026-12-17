"""Tests for the all-in-one native Windows distribution."""

import hashlib
import zipfile
from pathlib import Path

from scripts.build_windows_installer_zip import TOP_DIR, build_package


def test_windows_installer_zip_is_complete_and_excludes_local_state(tmp_path: Path) -> None:
    package = tmp_path / "SOC-Prime-Windows-Install.zip"
    checksum = tmp_path / "SOC-Prime-Windows-Install.zip.sha256"
    build_package(package, checksum)

    assert package.is_file()
    assert checksum.read_text(encoding="utf-8").startswith(
        hashlib.sha256(package.read_bytes()).hexdigest()
    )
    with zipfile.ZipFile(package) as archive:
        names = set(archive.namelist())
        required = {
            f"{TOP_DIR}/RUN-SOC-PRIME.bat",
            f"{TOP_DIR}/STOP-SOC-PRIME.bat",
            f"{TOP_DIR}/UNINSTALL-SOC-PRIME.bat",
            f"{TOP_DIR}/scripts/windows/run-soc-prime.ps1",
            f"{TOP_DIR}/scripts/windows/stop-soc-prime.ps1",
            f"{TOP_DIR}/scripts/windows/remove-local-secrets.ps1",
            f"{TOP_DIR}/scripts/windows/export-local-cert.py",
            f"{TOP_DIR}/api/main.py",
            f"{TOP_DIR}/trace_soc/schema.py",
            f"{TOP_DIR}/ui/package-lock.json",
            f"{TOP_DIR}/packaging/windows-sensor/installer/install.ps1",
            f"{TOP_DIR}/SHA256SUMS.txt",
        }
        assert required <= names
        assert not any(name.endswith("/.env") or "/.certs/" in name for name in names)
        assert not any("/.venv/" in name or "/node_modules/" in name for name in names)
        assert not any(name.endswith(".db") for name in names)

        for row in archive.read(f"{TOP_DIR}/SHA256SUMS.txt").decode("utf-8").splitlines():
            digest, relative_path = row.split("  ", 1)
            assert hashlib.sha256(archive.read(f"{TOP_DIR}/{relative_path}")).hexdigest() == digest
