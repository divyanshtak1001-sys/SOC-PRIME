#!/usr/bin/env bash
set -euo pipefail

# Generate a scoped self-signed TLS certificate for the Kali collector listener
# bound to the VirtualBox host-only adapter IP (default: 192.168.56.1).
# Output is stored in .certs/ (gitignored).

HOST_IP="${1:-192.168.56.1}"
CERT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.certs"
KEY_FILE="${CERT_DIR}/collector.key"
CERT_FILE="${CERT_DIR}/collector.crt"

if [[ "${HOST_IP}" == "0.0.0.0" || "${HOST_IP}" == "::" || "${HOST_IP}" == "*" ]]; then
    echo "ERROR: Refusing wildcard IP '${HOST_IP}'. Specify the VirtualBox host-only IP." >&2
    exit 1
fi

mkdir -p "${CERT_DIR}"
chmod 700 "${CERT_DIR}"

openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
    -keyout "${KEY_FILE}" \
    -out "${CERT_FILE}" \
    -subj "/CN=soc-prime-collector-listener" \
    -addext "subjectAltName = IP:${HOST_IP}" \
    -addext "keyUsage = digitalSignature, keyEncipherment" \
    -addext "extendedKeyUsage = serverAuth"

chmod 600 "${KEY_FILE}"
chmod 644 "${CERT_FILE}"

FINGERPRINT="$(openssl x509 -in "${CERT_FILE}" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:lower:]' '[:upper:]')"

echo ""
echo "Generated self-signed TLS certificate for ${HOST_IP}:"
echo "  Key : ${KEY_FILE}"
echo "  Cert: ${CERT_FILE}"
echo "  SHA-256 Pin: ${FINGERPRINT}"
echo ""
echo "Start collector listener with:"
echo "  uvicorn api.collector_app:collector_app --host ${HOST_IP} --port 8001 --ssl-keyfile .certs/collector.key --ssl-certfile .certs/collector.crt"
