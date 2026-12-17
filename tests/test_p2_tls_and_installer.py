"""Automated TLS 1.2 certificate discovery, pin enforcement, readiness, and installer tests."""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import uvicorn

from api.collector_app import collector_app
from api.config import Settings, get_settings
from api.dependencies import RateLimiter, get_event_store, get_ingest_rate_limiter
from trace_soc.store.sqlite import SqliteEventStore

REPO_ROOT = Path(__file__).resolve().parent.parent
COMMON_PS1 = REPO_ROOT / "packaging" / "windows-sensor" / "installer" / "common.ps1"
SETUP_WIZARD_PS1 = REPO_ROOT / "packaging" / "windows-sensor" / "installer" / "setup-wizard.ps1"
COLLECTOR_PS1 = REPO_ROOT / "collector" / "windows_collector.ps1"

PWSH = shutil.which("pwsh")


def _require_pwsh() -> str:
    if not PWSH:
        pytest.skip("pwsh is not installed in this environment")
    return PWSH


def _run_pwsh(script: str, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    pwsh_bin = _require_pwsh()
    return subprocess.run(  # noqa: S603
        [pwsh_bin, "-NoProfile", "-Command", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _generate_cert(cert_dir: Path, host: str = "127.0.0.1") -> tuple[Path, Path, str]:
    openssl_bin = shutil.which("openssl")
    assert openssl_bin, "openssl binary is required for TLS tests"
    key_path = cert_dir / "test.key"
    crt_path = cert_dir / "test.crt"
    der_path = cert_dir / "test.der"
    subprocess.run(  # noqa: S603
        [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(crt_path),
            "-subj",
            "/CN=soc-prime-test",
            "-addext",
            f"subjectAltName = IP:{host}",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(  # noqa: S603
        [openssl_bin, "x509", "-in", str(crt_path), "-outform", "DER", "-out", str(der_path)],
        check=True,
        capture_output=True,
    )
    pin = hashlib.sha256(der_path.read_bytes()).hexdigest().upper()
    return key_path, crt_path, pin


class _ReadyHandler(BaseHTTPRequestHandler):
    ready_path = "/api/v1/ready"
    ready_code = 200
    ready_body = b'{"status":"ok","ready":true,"version":"0.1.0","database":"connected","wal_mode":true,"migration_version":"884b4df0886f"}'

    def do_GET(self) -> None:
        if self.path == self.ready_path:
            self.send_response(self.ready_code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(self.ready_body)
            return
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b'{"detail":"Not Found"}')

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def tls_cert(tmp_path: Path) -> tuple[Path, Path, str]:
    return _generate_cert(tmp_path)


def _start_http_server(
    handler_cls: type[BaseHTTPRequestHandler],
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[HTTPServer, threading.Thread, int]:
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    if ssl_ctx is not None:
        srv.socket = ssl_ctx.wrap_socket(srv.socket, server_side=True)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, port


def test_tls12_discovery_correct_and_incorrect_pin(tls_cert: tuple[Path, Path, str]) -> None:
    """Verify valid TLS 1.2 handshake, exact DER SHA-256 discovery, matching pin pass, and wrong pin reject."""
    key_path, crt_path, expected_pin = tls_cert
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))

    srv, _t, port = _start_http_server(_ReadyHandler, ssl_ctx=ctx)
    try:
        ps = f"""
        . '{COMMON_PS1}'
        $probe = Get-ServerCertSha256 -HostName '127.0.0.1' -Port {port} -TimeoutMs 3000
        $okReady = Test-SocPrimeReadiness -BackendUrl 'https://127.0.0.1:{port}' -PinnedSha256 $probe.Sha256
        $badReady = Test-SocPrimeReadiness -BackendUrl 'https://127.0.0.1:{port}' -PinnedSha256 ('0' * 64)
        [PSCustomObject]@{{
            probe_ok      = $probe.Success
            probe_sha     = $probe.Sha256
            probe_proto   = $probe.TlsProtocol
            ok_ready      = $okReady.Ready
            ok_status     = $okReady.StatusCode
            bad_ready     = $badReady.Ready
            bad_err_type  = $badReady.ErrorType
        }} | ConvertTo-Json -Compress
        """
        proc = _run_pwsh(ps)
        assert proc.returncode == 0, proc.stderr
        out = json.loads(proc.stdout.strip())
        assert out["probe_ok"] is True
        assert out["probe_sha"] == expected_pin
        assert out["probe_proto"] == "Tls12"
        assert out["ok_ready"] is True
        assert out["ok_status"] == 200
        assert out["bad_ready"] is False
        assert out["bad_err_type"] == "tls_validation_failed"
    finally:
        srv.shutdown()
        srv.server_close()


def test_missing_certificate_and_tls_version_mismatch(tls_cert: tuple[Path, Path, str]) -> None:
    """Verify handshake without cert and TLS 1.3-only server mismatch fail safely with diagnostics."""
    key_path, crt_path, _pin = tls_cert

    # 1. Server that closes TCP socket immediately mid-TLS (simulates missing/aborted cert handshake)
    sock_nocert = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_nocert.bind(("127.0.0.1", 0))
    sock_nocert.listen(2)
    nocert_port = int(sock_nocert.getsockname()[1])

    def _accept_and_close() -> None:
        try:
            conn, _ = sock_nocert.accept()
            conn.close()
        except OSError:
            pass

    t1 = threading.Thread(target=_accept_and_close, daemon=True)
    t1.start()

    # 2. TLS 1.3-only server (rejects TLS 1.2-only probe)
    ctx_13 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx_13.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx_13.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx_13.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
    srv13, _t2, port13 = _start_http_server(_ReadyHandler, ssl_ctx=ctx_13)

    try:
        ps = f"""
        . '{COMMON_PS1}'
        $pNoCert = Get-ServerCertSha256 -HostName '127.0.0.1' -Port {nocert_port} -TimeoutMs 2000
        $p13 = Get-ServerCertSha256 -HostName '127.0.0.1' -Port {port13} -TimeoutMs 2000
        [PSCustomObject]@{{
            nocert_ok   = $pNoCert.Success
            nocert_type = $pNoCert.ErrorType
            tls13_ok    = $p13.Success
            tls13_type  = $p13.ErrorType
        }} | ConvertTo-Json -Compress
        """
        proc = _run_pwsh(ps)
        assert proc.returncode == 0, proc.stderr
        out = json.loads(proc.stdout.strip())
        assert out["nocert_ok"] is False
        assert out["nocert_type"] in ("tls_handshake_failed", "missing_certificate")
        assert out["tls13_ok"] is False
        assert out["tls13_type"] == "tls_handshake_failed"
    finally:
        sock_nocert.close()
        srv13.shutdown()
        srv13.server_close()


def test_collector_timeout_and_invalid_readiness_route(tls_cert: tuple[Path, Path, str]) -> None:
    """Verify silent/stalled socket triggers timeout and missing /api/v1/ready returns 404 failure."""
    key_path, crt_path, pin = tls_cert

    # 1. Silent server that accepts TCP and never speaks TLS
    silent_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    silent_sock.bind(("127.0.0.1", 0))
    silent_sock.listen(2)
    silent_port = int(silent_sock.getsockname()[1])
    held_conns: list[socket.socket] = []

    def _hold() -> None:
        try:
            c, _ = silent_sock.accept()
            held_conns.append(c)
        except OSError:
            pass

    threading.Thread(target=_hold, daemon=True).start()

    # 2. HTTPS server missing /api/v1/ready route
    class _MissingReadyHandler(_ReadyHandler):
        ready_path = "/api/v1/other"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
    srv404, _t2, port404 = _start_http_server(_MissingReadyHandler, ssl_ctx=ctx)

    try:
        ps = f"""
        . '{COMMON_PS1}'
        $pTimeout = Get-ServerCertSha256 -HostName '127.0.0.1' -Port {silent_port} -TimeoutMs 600
        $r404 = Test-SocPrimeReadiness -BackendUrl 'https://127.0.0.1:{port404}' -PinnedSha256 '{pin}' -TimeoutMs 2500
        [PSCustomObject]@{{
            timeout_ok   = $pTimeout.Success
            timeout_type = $pTimeout.ErrorType
            r404_ready   = $r404.Ready
            r404_status  = $r404.StatusCode
            r404_type    = $r404.ErrorType
        }} | ConvertTo-Json -Compress
        """
        proc = _run_pwsh(ps)
        assert proc.returncode == 0, proc.stderr
        out = json.loads(proc.stdout.strip())
        assert out["timeout_ok"] is False
        assert out["timeout_type"] in ("timeout", "tls_handshake_failed")
        assert out["r404_ready"] is False
        assert out["r404_status"] == 404
        assert out["r404_type"] == "http_status"
    finally:
        for c in held_conns:
            c.close()
        silent_sock.close()
        srv404.shutdown()
        srv404.server_close()


def test_http_vs_https_mismatch_and_no_http_downgrade(
    tls_cert: tuple[Path, Path, str], tmp_path: Path
) -> None:
    """Verify http:// against HTTPS is refused, https:// against plain HTTP fails without downgrade, and existing config is preserved."""
    key_path, crt_path, pin = tls_cert
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))

    https_srv, _t1, https_port = _start_http_server(_ReadyHandler, ssl_ctx=ctx)
    plain_srv, _t2, http_port = _start_http_server(_ReadyHandler, ssl_ctx=None)

    existing_cfg = tmp_path / "config.json"
    sentinel_text = '{"backend_url":"https://192.168.56.1:8001","preserved":true}'
    existing_cfg.write_text(sentinel_text, encoding="utf-8")

    try:
        ps = f"""
        . '{COMMON_PS1}'
        $httpAgainstHttps = Test-SocPrimeReadiness -BackendUrl 'http://127.0.0.1:{https_port}' -PinnedSha256 '{pin}'
        $httpsAgainstHttp = Get-ServerCertSha256 -HostName '127.0.0.1' -Port {http_port} -TimeoutMs 2000
        [PSCustomObject]@{{
            http_scheme_ready = $httpAgainstHttps.Ready
            http_scheme_type  = $httpAgainstHttps.ErrorType
            https_on_http_ok  = $httpsAgainstHttp.Success
            https_on_http_err = $httpsAgainstHttp.ErrorType
        }} | ConvertTo-Json -Compress
        """
        proc = _run_pwsh(ps)
        assert proc.returncode == 0, proc.stderr
        out = json.loads(proc.stdout.strip())
        assert out["http_scheme_ready"] is False
        assert out["http_scheme_type"] == "insecure_scheme"
        assert out["https_on_http_ok"] is False
        assert out["https_on_http_err"] == "tls_handshake_failed"

        # Running setup-wizard against plain HTTP listener must fail and preserve existing config.json
        wiz_cmd = f"127.0.0.1`n{http_port}`n"
        wiz_res = _run_pwsh(
            f"@'\n{wiz_cmd}'@ | & '{SETUP_WIZARD_PS1}' -OutputConfigPath '{existing_cfg}'; exit $LASTEXITCODE"
        )
        assert wiz_res.returncode != 0
        assert existing_cfg.read_text(encoding="utf-8") == sentinel_text
    finally:
        https_srv.shutdown()
        https_srv.server_close()
        plain_srv.shutdown()
        plain_srv.server_close()


def test_collector_id_validation_and_missing_auth_token(tmp_path: Path) -> None:
    """Verify accidental collector IDs ('Y', 'yes', etc.) are rejected and missing token fails closed."""
    missing_token = tmp_path / "missing.token.dpapi"
    ps = f"""
    . '{COMMON_PS1}'
    $badIds = @('Y', 'y', 'yes', 'N', 'no', '1', '', 'bad id!', 'a')
    $badResults = @($badIds | ForEach-Object {{ Test-ValidCollectorId -CollectorId $_ }})
    $goodResult = Test-ValidCollectorId -CollectorId 'win10-lab-vm-01'
    [PSCustomObject]@{{
        any_bad_accepted = ($badResults -contains $true)
        good_accepted    = $goodResult
    }} | ConvertTo-Json -Compress
    """
    proc = _run_pwsh(ps)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip())
    assert out["any_bad_accepted"] is False
    assert out["good_accepted"] is True

    # Collector -TestHeartbeatOnce with missing token file must exit non-zero
    cfg_file = tmp_path / "collector_cfg.json"
    cfg_file.write_text(
        json.dumps(
            {
                "backend_url": "https://127.0.0.1:8001",
                "tls_pinned_sha256": "A" * 64,
                "token_file": str(missing_token),
                "collector_id": "win10-lab-vm-01",
                "checkpoint_file": str(tmp_path / "cp.json"),
                "log_file": str(tmp_path / "collector.log"),
                "status_file": str(tmp_path / "status.json"),
                "channels": ["System"],
            }
        ),
        encoding="utf-8",
    )
    hb_missing = _run_pwsh(f"& '{COLLECTOR_PS1}' -ConfigFile '{cfg_file}' -TestHeartbeatOnce")
    assert hb_missing.returncode != 0


def test_successful_authenticated_https_heartbeat_end_to_end(
    tls_cert: tuple[Path, Path, str], tmp_path: Path
) -> None:
    """Verify PowerShell collector sends pinned TLS 1.2 authenticated heartbeat to collector_app."""
    key_path, crt_path, pin = tls_cert
    token = "test_rotated_collector_token_64chars_0123456789abcdef0123456789"

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        db_path = tf.name
    store = SqliteEventStore(db_url=f"sqlite:///{db_path}")

    def override_settings() -> Settings:
        return Settings(
            collector_token=token,  # type: ignore[arg-type]
            database_url=store.db_url,
            rate_limit_ingest=200,
        )

    collector_app.dependency_overrides[get_settings] = override_settings
    collector_app.dependency_overrides[get_event_store] = lambda: store
    collector_app.dependency_overrides[get_ingest_rate_limiter] = lambda: RateLimiter(200)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()

    uv_config = uvicorn.Config(
        collector_app,
        host="127.0.0.1",
        port=port,
        ssl_keyfile=str(key_path),
        ssl_certfile=str(crt_path),
        log_level="error",
    )
    server = uvicorn.Server(uv_config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()

    try:
        for _ in range(40):
            if server.started:
                break
            time.sleep(0.1)
        assert server.started

        token_file = tmp_path / "plain.token"
        token_file.write_text(token, encoding="utf-8")
        cfg_file = tmp_path / "collector_cfg.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "backend_url": f"https://127.0.0.1:{port}",
                    "tls_pinned_sha256": pin,
                    "token_file": str(token_file),
                    "collector_id": "win10-lab-vm-01",
                    "checkpoint_file": str(tmp_path / "cp.json"),
                    "log_file": str(tmp_path / "collector.log"),
                    "status_file": str(tmp_path / "status.json"),
                    "channels": ["System"],
                }
            ),
            encoding="utf-8",
        )
        (tmp_path / "cp.json").write_text('{"System": 0}', encoding="utf-8")

        # Run Send-CollectorHeartbeat directly (avoids Windows-only Get-WinEvent in Linux pwsh)
        ps = f"""
        . '{COMMON_PS1}'
        $ready = Test-SocPrimeReadiness -BackendUrl 'https://127.0.0.1:{port}' -PinnedSha256 '{pin}'
        if (-not $ready.Ready) {{ throw "Not ready: $($ready.Error)" }}

        $collectorSrc = Get-Content -Path '{COLLECTOR_PS1}' -Raw -Encoding UTF8
        $trimmedSrc = ($collectorSrc -split '# 8\\. Modes:')[0]
        Invoke-Expression $trimmedSrc
        $script:LogFilePath = '{tmp_path / "collector.log"}'
        Configure-TlsSecurity -BackendUrl 'https://127.0.0.1:{port}' -PinnedSha256 '{pin}'
        $res = Send-CollectorHeartbeat -BackendUrl 'https://127.0.0.1:{port}' -Token '{token}' `
            -CollectorId 'win10-lab-vm-01' -Checkpoints @{{ 'System' = 42 }} -LagMetrics @{{ 'System' = 0 }}
        $res | ConvertTo-Json -Compress
        """
        proc = _run_pwsh(ps, timeout=25)
        assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
        res_json = json.loads(proc.stdout.strip().splitlines()[-1])
        assert res_json["Success"] is True, (
            f"Heartbeat failed: {res_json}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )

        collectors = store.list_collectors()
        assert len(collectors) == 1
        assert collectors[0].collector_id == "win10-lab-vm-01"
        assert collectors[0].status == "healthy"
    finally:
        server.should_exit = True
        t.join(timeout=5)
        collector_app.dependency_overrides.clear()
        store.close()
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{db_path}{suffix}")
            if p.exists():
                p.unlink()
