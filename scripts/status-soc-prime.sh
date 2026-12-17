#!/usr/bin/env bash
set -euo pipefail

# Report actual live status of SOC Prime Kali services, ports, DB, and collectors.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ -f ".env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

COLLECTOR_HOST="${SOC_PRIME_COLLECTOR_HOST:-192.168.56.1}"
COLLECTOR_PORT="${SOC_PRIME_COLLECTOR_PORT:-8001}"
CONTROL_HOST="${SOC_PRIME_HOST:-127.0.0.1}"
CONTROL_PORT="${SOC_PRIME_PORT:-8000}"

COLLECTOR_SCHEME="http"
CURL_TLS_FLAGS=()
if [[ -f "${ROOT_DIR}/.certs/collector.crt" && -f "${ROOT_DIR}/.certs/collector.key" ]]; then
    COLLECTOR_SCHEME="https"
    CURL_TLS_FLAGS=(--cacert "${ROOT_DIR}/.certs/collector.crt")
fi

echo "=== SOC Prime Kali Status ==="
if systemctl --user list-unit-files soc-prime.service >/dev/null 2>&1 && \
   systemctl --user list-unit-files soc-prime.service | grep -q "soc-prime.service"; then
    echo "Systemd user unit : $(systemctl --user is-active soc-prime.service || true)"
else
    echo "Systemd user unit : not installed"
fi

echo "Host-only iface   : $(ip -br addr show vboxnet0 2>/dev/null || echo 'missing')"
echo "Listening sockets :"
ss -lntp 2>/dev/null | grep -E ":${CONTROL_PORT}|:${COLLECTOR_PORT}|:5173" || echo "  (none)"

echo -n "Control readiness : "
curl -sf "http://${CONTROL_HOST}:${CONTROL_PORT}/api/v1/ready" || echo "UNREACHABLE"
echo ""

echo -n "Collector ready   : "
curl -sf "${CURL_TLS_FLAGS[@]}" "${COLLECTOR_SCHEME}://${COLLECTOR_HOST}:${COLLECTOR_PORT}/api/v1/ready" || echo "UNREACHABLE"
echo ""

echo -n "Frontend UI       : "
if curl -sf "http://127.0.0.1:5173/" >/dev/null 2>&1; then
    echo "OK (http://127.0.0.1:5173/monitoring)"
else
    echo "UNREACHABLE"
fi

if [[ -f "${ROOT_DIR}/.certs/collector.crt" ]]; then
    PIN="$(openssl x509 -in "${ROOT_DIR}/.certs/collector.crt" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:lower:]' '[:upper:]')"
    echo "Collector TLS Pin : ${PIN}"
fi
