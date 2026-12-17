#!/usr/bin/env bash
set -euo pipefail

# Start SOC Prime Kali monitoring stack (Control Plane :8000, Collector :8001, UI :5173)
# Uses systemd user unit if installed; otherwise manages background PIDs under .run/.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ ! -f ".env" ]]; then
    echo "ERROR: .env file not found. Copy .env.example to .env first." >&2
    exit 1
fi

set -a
# shellcheck disable=SC1091
source .env
set +a

COLLECTOR_HOST="${SOC_PRIME_COLLECTOR_HOST:-192.168.56.1}"
COLLECTOR_PORT="${SOC_PRIME_COLLECTOR_PORT:-8001}"
CONTROL_HOST="${SOC_PRIME_HOST:-127.0.0.1}"
CONTROL_PORT="${SOC_PRIME_PORT:-8000}"

if ! ip -brief addr | grep -q "${COLLECTOR_HOST}"; then
    if command -v VBoxManage >/dev/null 2>&1; then
        VBoxManage hostonlyif ipconfig vboxnet0 --ip "${COLLECTOR_HOST}" --netmask 255.255.255.0 >/dev/null 2>&1 || true
    fi
fi

if systemctl --user list-unit-files soc-prime.service >/dev/null 2>&1 && \
   systemctl --user list-unit-files soc-prime.service | grep -q "soc-prime.service"; then
    if systemctl --user is-active --quiet soc-prime.service; then
        echo "SOC Prime systemd user service is already active."
    else
        echo "Starting SOC Prime via systemd user service (soc-prime.service)..."
        systemctl --user start soc-prime.service
    fi
else
    mkdir -p "${ROOT_DIR}/.run" "${ROOT_DIR}/logs"
    if [[ -f "${ROOT_DIR}/.run/monitor.pid" ]] && kill -0 "$(cat "${ROOT_DIR}/.run/monitor.pid")" 2>/dev/null; then
        echo "SOC Prime background supervisor already running (PID $(cat "${ROOT_DIR}/.run/monitor.pid"))."
    else
        nohup "${ROOT_DIR}/scripts/start_kali_monitor.sh" >> "${ROOT_DIR}/logs/monitor.log" 2>&1 &
        echo "$!" > "${ROOT_DIR}/.run/monitor.pid"
        echo "Started SOC Prime background supervisor (PID $(cat "${ROOT_DIR}/.run/monitor.pid"))."
    fi
fi

# Verify actual readiness on all 3 services before returning success
COLLECTOR_SCHEME="http"
CURL_TLS_FLAGS=()
if [[ -f "${ROOT_DIR}/.certs/collector.crt" && -f "${ROOT_DIR}/.certs/collector.key" ]]; then
    COLLECTOR_SCHEME="https"
    CURL_TLS_FLAGS=(--cacert "${ROOT_DIR}/.certs/collector.crt")
fi

for _ in $(seq 1 25); do
    c_ok=0; k_ok=0; u_ok=0
    curl -sf "http://${CONTROL_HOST}:${CONTROL_PORT}/api/v1/ready" >/dev/null 2>&1 && c_ok=1
    curl -sf "${CURL_TLS_FLAGS[@]}" "${COLLECTOR_SCHEME}://${COLLECTOR_HOST}:${COLLECTOR_PORT}/api/v1/ready" >/dev/null 2>&1 && k_ok=1
    curl -sf "http://127.0.0.1:5173/" >/dev/null 2>&1 && u_ok=1
    if [[ "${c_ok}" -eq 1 && "${k_ok}" -eq 1 && "${u_ok}" -eq 1 ]]; then
        echo "SOC Prime READY:"
        echo "  Dashboard : http://127.0.0.1:5173/monitoring"
        echo "  Control   : http://${CONTROL_HOST}:${CONTROL_PORT}/api/v1/ready"
        echo "  Collector : ${COLLECTOR_SCHEME}://${COLLECTOR_HOST}:${COLLECTOR_PORT}/api/v1/ready"
        exit 0
    fi
    sleep 1
done

echo "ERROR: Timed out waiting for SOC Prime health checks to pass." >&2
"${ROOT_DIR}/scripts/status-soc-prime.sh" || true
exit 1
