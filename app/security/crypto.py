"""
SecureVault Micro-Finance — Cryptographic Primitives.

Implements:
1. Envelope Encryption (KEK -> wrapped DEK -> AES-256-GCM with 96-bit nonces
   and Additional Authenticated Data [AAD] bound to `customer_id:field_name`
   to prevent ciphertext row-swapping).
2. HMAC-SHA256 Blind Indexing (for exact-match CNIC lookup without decrypting DB)
   and HMAC-SHA256 Session Cookie Signing.
3. Ed25519 Asymmetric Digital Signatures (PEM-encoded, OpenSSL-verifiable) for
   tamper-evident audit logs and loan decisions.
4. PII Masking helpers for Compliance/Audit confidentiality-vs-auditability balance.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import (
    ED25519_PRIV_PATH,
    ED25519_PUB_PATH,
    HMAC_KEY_PATH,
    KEK_PATH,
    WRAPPED_DEK_PATH,
)


def _restrict_file_permissions(path: Path) -> None:
    """Best-effort OS permission restriction on key files (0600 on POSIX)."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


class CryptoManager:
    """Manages KEK/DEK envelope encryption, HMAC keys, and Ed25519 signing keys."""

    def __init__(self) -> None:
        self._kek: bytes = self._load_or_create_key(KEK_PATH, 32)
        self._dek: bytes = self._load_or_create_wrapped_dek()
        self._hmac_key: bytes = self._load_or_create_key(HMAC_KEY_PATH, 32)
        self._ed25519_priv, self._ed25519_pub = self._load_or_create_ed25519()
        self._aesgcm = AESGCM(self._dek)

    @staticmethod
    def _load_or_create_key(path: Path, length: int) -> bytes:
        if path.exists():
            data = path.read_bytes()
            if len(data) == length:
                return data
        key = os.urandom(length)
        path.write_bytes(key)
        _restrict_file_permissions(path)
        return key

    def _load_or_create_wrapped_dek(self) -> bytes:
        kek_cipher = AESGCM(self._kek)
        aad = b"securevault:dek:v1"
        if WRAPPED_DEK_PATH.exists():
            blob = WRAPPED_DEK_PATH.read_bytes()
            nonce, ct = blob[:12], blob[12:]
            return kek_cipher.decrypt(nonce, ct, aad)
        dek = os.urandom(32)
        nonce = os.urandom(12)
        ct = kek_cipher.encrypt(nonce, dek, aad)
        WRAPPED_DEK_PATH.write_bytes(nonce + ct)
        _restrict_file_permissions(WRAPPED_DEK_PATH)
        return dek

    @staticmethod
    def _load_or_create_ed25519() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
        if ED25519_PRIV_PATH.exists() and ED25519_PUB_PATH.exists():
            priv = serialization.load_pem_private_key(
                ED25519_PRIV_PATH.read_bytes(), password=None
            )
            pub = serialization.load_pem_public_key(ED25519_PUB_PATH.read_bytes())
            assert isinstance(priv, Ed25519PrivateKey)
            assert isinstance(pub, Ed25519PublicKey)
            return priv, pub

        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        ED25519_PRIV_PATH.write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        _restrict_file_permissions(ED25519_PRIV_PATH)
        ED25519_PUB_PATH.write_bytes(
            pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        return priv, pub

    # --- AES-256-GCM Field-Level Encryption ---

    def encrypt_field(self, plaintext: str, aad: str) -> str:
        """
        Encrypt a PII string with AES-256-GCM using a fresh 96-bit nonce.
        `aad` binds the ciphertext to its owning record & column (e.g. `customer:42:cnic`).
        """
        nonce = os.urandom(12)
        ct = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
        return base64.b64encode(nonce + ct).decode("ascii")

    def decrypt_field(self, token: str, aad: str) -> str:
        """
        Decrypt and authenticate a PII field.
        Raises InvalidTag if ciphertext or AAD was tampered with or swapped between rows.
        """
        raw = base64.b64decode(token.encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        pt = self._aesgcm.decrypt(nonce, ct, aad.encode("utf-8"))
        return pt.decode("utf-8")

    # --- HMAC-SHA256 Blind Index & Cookie Signing ---

    def blind_index(self, value: str, purpose: str = "cnic") -> str:
        """Deterministic keyed hash for exact-match search on encrypted fields."""
        normalized = value.strip().lower()
        msg = f"{purpose}:{normalized}".encode("utf-8")
        return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()

    def sign_hmac(self, payload: str) -> str:
        """Generate an HMAC-SHA256 hex digest for session cookies."""
        return hmac.new(
            self._hmac_key, payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def verify_hmac(self, payload: str, signature: str) -> bool:
        """Constant-time HMAC verification to prevent timing side-channels."""
        expected = self.sign_hmac(payload)
        return hmac.compare_digest(expected, signature)

    # --- Ed25519 Digital Signatures ---

    def sign_ed25519(self, message: str) -> str:
        """Sign a UTF-8 message (e.g., SHA-256 entry_hash) with Ed25519."""
        sig = self._ed25519_priv.sign(message.encode("utf-8"))
        return base64.b64encode(sig).decode("ascii")

    def verify_ed25519(self, message: str, signature_b64: str) -> bool:
        """Verify an Ed25519 signature; returns False on any tampering."""
        try:
            sig = base64.b64decode(signature_b64.encode("ascii"))
            self._ed25519_pub.verify(sig, message.encode("utf-8"))
            return True
        except (InvalidSignature, ValueError, Exception):
            return False

    def public_key_pem(self) -> str:
        """Return Ed25519 public key in PEM format for external/OpenSSL verification."""
        return ED25519_PUB_PATH.read_text(encoding="utf-8")


# --- PII Masking Helpers (Confidentiality vs. Auditability) ---

def mask_cnic(cnic: str) -> str:
    """Mask CNIC leaving only the last character visible: 35202-1234567-7 -> *****-*******-7."""
    if not cnic or len(cnic) < 4:
        return "****"
    return "*" * (len(cnic) - 2) + cnic[-2:]


def mask_iban(iban: str) -> str:
    """Mask bank IBAN/account leaving only last 4 digits."""
    if not iban or len(iban) < 5:
        return "****"
    return "*" * (len(iban) - 4) + iban[-4:]


def mask_phone(phone: str) -> str:
    """Mask phone number leaving only last 3 digits."""
    if not phone or len(phone) < 4:
        return "****"
    return "*" * (len(phone) - 3) + phone[-3:]


def mask_income(income: str) -> str:
    """Return coarse income band for masked audit views."""
    try:
        val = float(income)
        if val < 50_000:
            return "< PKR 50k"
        if val < 150_000:
            return "PKR 50k–150k"
        if val < 300_000:
            return "PKR 150k–300k"
        return "> PKR 300k"
    except ValueError:
        return "REDACTED"


# Singleton instance used across the application
crypto = CryptoManager()
