"""
SecureVault Micro-Finance — Internal Root CA & ECDSA P-256 TLS Certificate Generator.

Generates:
- data/certs/securevault_root_ca.pem  (Internal Root CA certificate)
- data/certs/server_cert.pem          (ECDSA P-256 Server cert signed by Root CA)
- data/certs/server_key.pem           (Server private key)

Why ECDSA P-256?
- Equivalent 128-bit security to RSA-3072 with significantly faster TLS 1.3
  handshakes and smaller certificates on modest 3-machine office hardware.
"""

from __future__ import annotations

import datetime
import ipaddress
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.config import CA_CERT_PATH, CERTS_DIR, SERVER_CERT_PATH, SERVER_KEY_PATH  # noqa: E402


def generate_all_certs(force: bool = False) -> None:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    if not force and CA_CERT_PATH.exists() and SERVER_CERT_PATH.exists() and SERVER_KEY_PATH.exists():
        print("[TLS] Certificates already exist in", CERTS_DIR)
        return

    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Generate Internal Root CA (ECDSA P-256)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Micro-Finance"),
        x509.NameAttribute(NameOID.COMMON_NAME, "SecureVault Internal Root CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Generate Server Key & Cert signed by Internal Root CA
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Micro-Finance"),
        x509.NameAttribute(NameOID.COMMON_NAME, "securevault.local"),
    ])
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.DNSName("securevault.local"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        x509.IPAddress(ipaddress.IPv4Address("192.168.10.10")),
    ])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    CA_CERT_PATH.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    SERVER_CERT_PATH.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    SERVER_KEY_PATH.write_bytes(
        srv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    print(f"[TLS] Generated ECDSA P-256 Root CA & Server Cert in {CERTS_DIR}")


if __name__ == "__main__":
    generate_all_certs(force="--force" in sys.argv)
