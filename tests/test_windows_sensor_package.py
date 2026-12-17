"""Verification tests for the SOC Prime Windows Sensor deployment package."""

import hashlib
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from scripts.build_windows_sensor_zip import (
    COLLECTOR_SYNC_MAP,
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
        for src_name, dst_rel in COLLECTOR_SYNC_MAP.items():
            repo_bytes = (REPO_ROOT / "collector" / src_name).read_bytes()
            zip_bytes = zf.read(f"{TOP_DIR}/{dst_rel}")
            assert zip_bytes == repo_bytes

        # Validate JSON config metadata files
        version_doc = json.loads(zf.read(f"{TOP_DIR}/collector/version.json").decode("utf-8"))
        assert version_doc["execution_identity"] == "NT AUTHORITY\\LOCAL SERVICE"
        assert version_doc["external_dependencies"] == []

        example_cfg = json.loads(zf.read(f"{TOP_DIR}/config/config.example.json").decode("utf-8"))
        assert "Security" in example_cfg["channels"]
        assert "Application" in example_cfg["channels"]
        assert (
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
            in example_cfg["channels"]
        )
        assert "Microsoft-Windows-Sysmon/Operational" in example_cfg["channels"]


def test_windows_sensor_security_invariants() -> None:
    """Verify least-privilege identity, DPAPI protection, and zero SYSTEM escalation."""
    pkg_dir = REPO_ROOT / "packaging" / "windows-sensor"
    install_ps1 = (pkg_dir / "installer" / "install.ps1").read_text(encoding="utf-8")
    validate_ps1 = (pkg_dir / "installer" / "validate.ps1").read_text(encoding="utf-8")
    common_ps1 = (pkg_dir / "installer" / "common.ps1").read_text(encoding="utf-8")
    collector_ps1 = (REPO_ROOT / "collector" / "windows_collector.ps1").read_text(encoding="utf-8")
    legacy_install = (REPO_ROOT / "collector" / "install-collector.ps1").read_text(encoding="utf-8")

    # Service account must be LOCAL SERVICE, never registering collector tasks as SYSTEM
    assert "NT AUTHORITY\\LOCALSERVICE" in common_ps1
    assert "Register-ScheduledTask" not in legacy_install
    assert "Add-LocalGroupMember" not in install_ps1
    assert "S-1-5-32-573" not in install_ps1
    assert "(A;;0x1;;;S-1-5-19)" in common_ps1
    assert "Add-ReadOnlyLocalServiceAceToSddl" in install_ps1

    # Explicitly check Register-ScheduledTask calls never use SYSTEM UserId
    for ps_text in (install_ps1, validate_ps1):
        for line in ps_text.splitlines():
            if "New-ScheduledTaskPrincipal" in line:
                assert "SYSTEM" not in line
                assert "$script:ServiceUser" in line

    # DPAPI and TLS pinning primitives present
    assert "ProtectedData" in validate_ps1
    assert "Get-ScheduledTaskInfo" in validate_ps1
    assert "LastTaskResult" in validate_ps1
    assert "perm_check_bootstrap.log" in validate_ps1
    assert 'LOCAL SERVICE:(OI)(CI)(M)' in validate_ps1
    assert "ProtectedData" in collector_ps1
    assert "ServerCertificateValidationCallback" in collector_ps1
    assert "ToXml()" in collector_ps1
    assert "/api/v1/ready" in common_ps1
    assert "SslStream" in common_ps1

    # No HTTP downgrade fallback or trust-all in wizard/common
    setup_ps1 = (pkg_dir / "installer" / "setup-wizard.ps1").read_text(encoding="utf-8-sig")
    assert "Switch to plain HTTP" not in setup_ps1
    assert "Test-ValidCollectorId" in setup_ps1

    # No hardcoded bearer token literals in collector or installer scripts
    for script_path in list((pkg_dir / "installer").glob("*.ps1")) + [
        REPO_ROOT / "collector" / "windows_collector.ps1"
    ]:
        content = script_path.read_text(encoding="utf-8-sig")
        assert not re.search(
            r"""(?mi)^\s*(?:\$env:)?SOC_PRIME_COLLECTOR_TOKEN\s*=\s*['"][^'"]+['"]""",
            content,
        )

    # PowerShell 5.1 safety: StrictMode optional property helpers & safe native capture
    assert "Get-SafeConfigProperty" in common_ps1
    assert "Invoke-NativeCapture" in common_ps1
    assert "ProcessStartInfo" in common_ps1
    assert "& wevtutil gl" not in common_ps1
    assert "Get-SafeConfigProperty" in install_ps1


def test_native_windows_launcher_requests_firewall_and_application_logs() -> None:
    """Keep the one-click native sensor configured for built-in logs and optional firewall events."""
    launcher = (REPO_ROOT / "scripts" / "windows" / "run-soc-prime.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert '"Application"' in launcher
    assert '"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"' in launcher


def test_powershell_scripts_utf8_bom_and_syntax() -> None:
    """All .ps1/.psm1 scripts must have UTF-8 BOM, ASCII-clean text, and pass PowerShell parser."""
    ps_files = sorted(
        list((REPO_ROOT / "collector").rglob("*.ps*"))
        + list((REPO_ROOT / "lab").rglob("*.ps*"))
        + list((REPO_ROOT / "packaging" / "windows-sensor").rglob("*.ps*"))
        + list((REPO_ROOT / "scripts" / "windows").rglob("*.ps*"))
    )
    assert len(ps_files) >= 12

    for path in ps_files:
        if path.suffix.lower() not in (".ps1", ".psm1"):
            continue
        raw = path.read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf"), f"Missing UTF-8 BOM in {path}"
        decoded = raw[3:].decode("utf-8")
        non_ascii = [ch for ch in decoded if ord(ch) > 127]
        assert not non_ascii, f"Non-ASCII characters found in {path}: {non_ascii[:5]}"

    pwsh_bin = shutil.which("pwsh")
    if pwsh_bin:
        cmd = [
            pwsh_bin,
            "-NoProfile",
            "-Command",
            (
                "$errsTotal = 0; "
                "Get-ChildItem -Path 'collector','lab','packaging/windows-sensor','scripts/windows' -Include *.ps1,*.psm1 -Recurse | "
                "ForEach-Object { "
                "  $t=$null; $e=$null; "
                "  $null = [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$e); "
                '  if ($e.Count -gt 0) { Write-Error "$($_.FullName): $($e[0].Message)"; $errsTotal += $e.Count } '
                "}; "
                "if ($errsTotal -gt 0) { exit 1 }"
            ),
        ]
        res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)  # noqa: S603
        assert res.returncode == 0, f"PowerShell parser failed:\n{res.stderr}\n{res.stdout}"
