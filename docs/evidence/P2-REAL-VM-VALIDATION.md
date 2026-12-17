# SOC Prime — P2 Real VM Validation Evidence

> Date: 2026-12-03 · Host: Kali Linux · VM: VirtualBox `windows10`

## Status: **PARTIALLY VERIFIED** (Kali-side verified; Windows-side real-event step pending)

P2 is complete **only** when a real Windows event generated *inside the VM* is observed on Kali
through the actual collector → ingest → normalize → store → API → SSE path. That final step
requires running the sensor **inside the Windows VM**, which cannot be driven from the Kali shell.

### A. What was actually verified (with commands/results)

| Check | Command | Result |
|---|---|---|
| Host-only adapter up on 192.168.56.1/24 | `VBoxManage list hostonlyifs` / `ip -br addr` | PASS — `vboxnet0` Up |
| VM has hostonly NIC2 | `VBoxManage showvminfo windows10 --machinereadable` | PASS — `nic2=hostonly` |
| Windows guest reachable on host-only | `ping -c3 192.168.56.100` (earlier snapshot) → later corrected: real VM NIC is `192.168.56.101` | PASS — VM host-only NIC = `192.168.56.101` (`Ethernet 2`, MAC redacted, = VBox nic2). Guest→Kali `Test-NetConnection 192.168.56.1 -Port 8001` = **TcpTestSucceeded True**. |
| NAT address not routable (expected) | `ping 10.0.2.15` | 100% loss (NAT is guest-outbound only) |
| Collector listener binds host-only IP | `uvicorn api.collector_app:collector_app --host 192.168.56.1 --port 8001` | PASS — `ss` shows LISTEN on 192.168.56.1:8001 |
| Control plane binds localhost | `uvicorn api.main:app --host 127.0.0.1 --port 8000` | PASS — LISTEN 127.0.0.1:8000 |
| Health via host-only listener | `curl http://192.168.56.1:8001/api/v1/health` | `{"status":"ok","version":"0.1.0","database":"connected","wal_mode":true}` |
| Health via control plane | `curl http://127.0.0.1:8000/api/v1/health` | identical |
| Unauthenticated ingest rejected | `POST /ingest/raw-xml` no token | **401** |
| Authenticated heartbeat accepted | `POST /collectors/heartbeat` w/ real token | **200** |
| Sensor ZIP rebuilt from single source | `python scripts/build_windows_sensor_zip.py` | `config.example.json` → `http://192.168.56.1:8001` |

The raw-xml ingest contract (auth, normalization, dedup, quarantine, ack) is additionally covered by
the automated suite (`tests/test_p2_normalize_and_collector.py`, 15 tests) — all passing.

### B. Configuration correction applied

- Config templates (`collector/config.example.json`, `packaging/windows-sensor/config/config.example.json`)
  defaulted to `https://192.168.56.1:8001` with an empty pin. With **no** TLS certs present on Kali
  (`.certs/` absent), `https://` + empty pin would let the OS validate against a non-existent CA and
  fail. Changed template default to **`http://192.168.56.1:8001`** (plain HTTP over the isolated
  host-only net). HTTPS + pinning remains supported when certs are generated via
  `./scripts/generate_collector_cert.sh 192.168.56.1`.

### C. Windows-side step you must perform (human gate)

Follow `docs/windows/WINDOWS-SETUP.md` §5–§8. Minimum actions inside the VM:

1. Install/start the sensor against `http://192.168.56.1:8001` with the real collector token.
2. Generate a harmless **Security 4625** (failed logon) as shown in §8.
3. Paste back the Kali output of:
   - `curl -s http://127.0.0.1:8000/api/v1/collectors`
   - `curl -s 'http://127.0.0.1:8000/api/v1/events?channel=Security&limit=3'`

Once that output shows the VM's real host/event, P2 flips to **VERIFIED** and this evidence file
will be updated with the captured event JSON (host, channel, event_id, record_id, event_uid, time).

### D. Honest limitation

No real Windows event has been observed on Kali yet in this session. Nothing in this document
claims otherwise.
