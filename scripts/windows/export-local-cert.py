"""Export an ephemeral PKCS#12 certificate as PEM for the local HTTPS listener."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pfx", required=True, type=Path)
    parser.add_argument("--certificate", required=True, type=Path)
    parser.add_argument("--private-key", required=True, type=Path)
    args = parser.parse_args()

    password = os.environ.pop("SOC_PRIME_PFX_PASSWORD", "").encode("utf-8")
    if not password:
        raise SystemExit("SOC_PRIME_PFX_PASSWORD is required")

    private_key, certificate, _chain = pkcs12.load_key_and_certificates(
        args.pfx.read_bytes(), password
    )
    if private_key is None or certificate is None:
        raise SystemExit("The local TLS certificate bundle has no private key or certificate")

    args.certificate.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    args.private_key.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


if __name__ == "__main__":
    main()
