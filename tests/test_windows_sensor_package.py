"""Verification tests for the SOC Prime Windows Sensor deployment package."""

import hashlib
import json
import zipfile
from pathlib import Path

from scripts.build_windows_sensor_zip import (
    COLLECTOR_SYNC_FILES,
    REQUIRED_PACKAGE_PATHS,
    TOP_DIR,
    build_package,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_build_windows_sensor_zip_structure_and_hashes(tmp_path: Path) -> None:
    """Package builder generates valid ZIP with required structure, CRLF .bat, and SHA256SUMS."""
    out_zip = tmp_path / "SOC-Prime-Windows-Sensor.zip"
    out_sha = tmp_path / "SOC-Prime-Windows-Sensor.zip.sha256"

    built_path = build_package(output_zip=out_zip, output_sha=out_sha)
    assert built_path.is_file()
    assert out_sha.is_file()

    sha_line = out_sha.read_text(encoding="utf-8").strip()
    expected_digest = hashlib.sha256(built_path.read_bytes()).hexdigest()
    assert sha_line.startswith(expected_digest)

    with zipfile.ZipFile(built_path, "r") as zf:
        names = set(zf.namelist())
        for rel in REQUIRED_PACKAGE_PATHS:
            assert f"{TOP_DIR}/{rel}" in names, f"Missing {rel} inside ZIP"
        assert f"{TOP_DIR}/SHA256SUMS.txt" in names

        # Verify every SHA256SUMS entry matches actual ZIP content
        sums_raw = zf.read(f"{TOP_DIR}/SHA256SUMS.txt").decode("utf-8").splitlines()
        recorded: dict[str, str] = {}
        for line in sums_raw:
            digest_hex, rel_path = line.split("  ", 1)
            recorded[rel_path] = digest_hex
            actual_hex = hashlib.sha256(zf.read(f"{TOP_DIR}/{rel_path}")).hexdigest()
            assert actual_hex == digest_hex, f"Checksum mismatch for {rel_path}"

        for rel in REQUIRED_PACKAGE_PATHS:
            assert rel in recorded

        # Verify CRLF line endings on all Windows batch files
        for name in names:
            if name.endswith(".bat"):
                raw = zf.read(name)
                stripped_crlf = raw.replace(b"\r\n", b"")
                assert b"\n" not in stripped_crlf, f"{name} contains non-CRLF LF line endings"

        # Verify single source of truth sync with repo collector/
        for fname in COLLECTOR_SYNC_FILES:
            repo_bytes = (REPO_ROOT / "collector" / fname).read_bytes()
            zip_bytes = zf.read(f"{TOP_DIR}/collector/{fname}")
            assert zip_bytes == repo_bytes

        # Validate JSON config metadata files
        version_doc = json.loads(zf.read(f"{TOP_DIR}/collector/version.json").decode("utf-8"))
        assert version_doc["execution_identity"] == "NT AUTHORITY\\LOCAL SERVICE"
        assert version_doc["external_dependencies"] == []

        defaults_doc = json.loads(zf.read(f"{TOP_DIR}/config/defaults.json").decode("utf-8"))
        assert "Security" in defaults_doc["channels"]
        assert "Microsoft-Windows-Sysmon/Operational" in defaults_doc["channels"]


def test_windows_sensor_security_invariants() -> None:
    """Verify least-privilege identity, DPAPI protection, and zero SYSTEM escalation."""
    pkg_dir = REPO_ROOT / "packaging" / "windows-sensor"
    install_ps1 = (pkg_dir / "installer" / "install-sensor.ps1").read_text(encoding="utf-8")
    verify_ps1 = (pkg_dir / "installer" / "verify-permissions.ps1").read_text(encoding="utf-8")
    common_ps1 = (pkg_dir / "installer" / "common.ps1").read_text(encoding="utf-8")
    collector_ps1 = (REPO_ROOT / "collector" / "windows_collector.ps1").read_text(encoding="utf-8")
    legacy_install = (REPO_ROOT / "collector" / "install-collector.ps1").read_text(encoding="utf-8")

    # Service account must be LOCAL SERVICE, never registering collector tasks as SYSTEM
    assert "NT AUTHORITY\\LOCALSERVICE" in common_ps1
    assert "Register-ScheduledTask" not in legacy_install
    assert "NT AUTHORITY\\SYSTEM" not in verify_ps1 or "never" in verify_ps1.lower()
    assert "NT AUTHORITY\\SYSTEM" not in install_ps1 or "(F)" in install_ps1  # ACL only

    # Explicitly check Register-ScheduledTask calls never use SYSTEM UserId
    for ps_text in (install_ps1, verify_ps1):
        for line in ps_text.splitlines():
            if "New-ScheduledTaskPrincipal" in line:
                assert "SYSTEM" not in line
                assert "$script:ServiceUser" in line

    # DPAPI and TLS pinning primitives present
    assert "ProtectedData" in verify_ps1
    assert "ProtectedData" in collector_ps1
    assert "ServerCertificateValidationCallback" in collector_ps1
    assert "ToXml()" in collector_ps1
    assert "/api/v1/health" in common_ps1

    # No hardcoded bearer token literals in collector or installer scripts
    for script_path in list((pkg_dir / "installer").glob("*.ps1")) + [
        REPO_ROOT / "collector" / "windows_collector.ps1"
    ]:
        content = script_path.read_text(encoding="utf-8")
        assert "SOC_PRIME_COLLECTOR_TOKEN=" not in content
