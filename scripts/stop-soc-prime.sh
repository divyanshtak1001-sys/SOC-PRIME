#!/usr/bin/env bash
set -euo pipefail

# Stop SOC Prime Kali services gracefully without touching unrelated processes or SQLite data.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if systemctl --user list-unit-files soc-prime.service >/dev/null 2>&1 && \
   systemctl --user list-unit-files soc-prime.service | grep -q "soc-prime.service"; then
    if systemctl --user is-active --quiet soc-prime.service; then
        echo "Stopping soc-prime.service..."
        systemctl --user stop soc-prime.service
        echo "Stopped cleanly."
        exit 0
    fi
fi

PID_FILE="${ROOT_DIR}/.run/monitor.pid"
if [[ -f "${PID_FILE}" ]]; then
    SUP_PID="$(cat "${PID_FILE}")"
    if kill -0 "${SUP_PID}" 2>/dev/null; then
        echo "Stopping SOC Prime supervisor PID ${SUP_PID}..."
        kill -TERM "${SUP_PID}" 2>/dev/null || true
        for _ in $(seq 1 15); do
            if ! kill -0 "${SUP_PID}" 2>/dev/null; then
                break
            fi
            sleep 0.5
        done
    fi
    rm -f "${PID_FILE}"
    echo "Stopped cleanly."
else
    echo "No managed SOC Prime background PID or active systemd unit found."
fi
