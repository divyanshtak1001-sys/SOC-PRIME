#!/usr/bin/env bash
set -euo pipefail

# Start the complete SOC Prime Kali Linux monitoring stack in one command:
#   1. Alembic SQLite WAL migrations
#   2. Control-plane FastAPI server (127.0.0.1:8000 — never public)
#   3. Isolated VM Collector Listener (<HOSTONLY_IP>:8001 — optional TLS if .certs exists)
#   4. Live Web Dashboard UI (http://127.0.0.1:5173)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ ! -f ".env" ]]; then
    echo "ERROR: .env file not found. Copy .env.example to .env and set SOC_PRIME_COLLECTOR_TOKEN." >&2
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

if [[ "${COLLECTOR_HOST}" == "0.0.0.0" || "${COLLECTOR_HOST}" == "::" || "${CONTROL_HOST}" == "0.0.0.0" || "${CONTROL_HOST}" == "::" ]]; then
    echo "ERROR: Wildcard bind (0.0.0.0 or ::) is forbidden." >&2
    exit 1
fi

if ! ip -brief addr | grep -q "${COLLECTOR_HOST}"; then
    if command -v VBoxManage >/dev/null 2>&1; then
        echo "Host-only IP ${COLLECTOR_HOST} not active; configuring vboxnet0..."
        VBoxManage hostonlyif ipconfig vboxnet0 --ip "${COLLECTOR_HOST}" --netmask 255.255.255.0 >/dev/null 2>&1 || true
    fi
fi

if ! ip -brief addr | grep -q "${COLLECTOR_HOST}"; then
    echo "ERROR: IP ${COLLECTOR_HOST} was not found on any active Kali network interface!" >&2
    echo "       Verify VirtualBox host-only adapter 'vboxnet0' is active before starting." >&2
    exit 1
fi

# Prevent duplicate listeners if services are already running
for check_port in "${CONTROL_PORT}" "${COLLECTOR_PORT}" "5173"; do
    if ss -lnt 2>/dev/null | grep -qE ":${check_port}\b"; then
        echo "ERROR: Port ${check_port} is already in use. Stop existing SOC Prime services first." >&2
        exit 1
    fi
done

mkdir -p "${ROOT_DIR}/logs"
source "${ROOT_DIR}/.venv/bin/activate"

echo "[1/4] Applying SQLite WAL database migrations..."
alembic upgrade head

PIDS=()
cleanup() {
    echo ""
    echo "Stopping SOC Prime Kali services..."
    for pid in "${PIDS[@]}"; do
        kill "${pid}" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    echo "Stopped cleanly."
}
trap cleanup INT TERM EXIT

echo "[2/4] Starting Control Plane API on http://${CONTROL_HOST}:${CONTROL_PORT}..."
uvicorn api.main:app --host "${CONTROL_HOST}" --port "${CONTROL_PORT}" &
PIDS+=("$!")

CERT_KEY="${ROOT_DIR}/.certs/collector.key"
CERT_CRT="${ROOT_DIR}/.certs/collector.crt"
if [[ -f "${CERT_KEY}" && -f "${CERT_CRT}" ]]; then
    echo "[3/4] Starting Collector Listener (HTTPS) on https://${COLLECTOR_HOST}:${COLLECTOR_PORT}..."
    uvicorn api.collector_app:collector_app --host "${COLLECTOR_HOST}" --port "${COLLECTOR_PORT}" \
        --ssl-keyfile "${CERT_KEY}" --ssl-certfile "${CERT_CRT}" &
    PIDS+=("$!")
else
    echo "[3/4] Starting Collector Listener (HTTP host-only) on http://${COLLECTOR_HOST}:${COLLECTOR_PORT}..."
    echo "      (Run ./scripts/generate_collector_cert.sh ${COLLECTOR_HOST} for HTTPS pinning)"
    uvicorn api.collector_app:collector_app --host "${COLLECTOR_HOST}" --port "${COLLECTOR_PORT}" &
    PIDS+=("$!")
fi

echo "[4/4] Starting SOC Prime Web Dashboard on http://127.0.0.1:5173..."
(cd "${ROOT_DIR}/ui" && npm run dev -- --host 127.0.0.1 --port 5173) &
PIDS+=("$!")

echo ""
echo "=================================================================="
echo " SOC Prime Kali Server & Live Dashboard Running"
echo "=================================================================="
echo " Open Dashboard : http://127.0.0.1:5173/monitoring"
echo " Control API    : http://${CONTROL_HOST}:${CONTROL_PORT}/docs"
echo " VM Endpoint    : ${COLLECTOR_HOST}:${COLLECTOR_PORT}"
echo " Press Ctrl+C to stop all services."
echo "=================================================================="

wait
