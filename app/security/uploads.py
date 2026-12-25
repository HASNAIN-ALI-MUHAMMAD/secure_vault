"""
SecureVault Micro-Finance — Hardened Document Upload Validator.

Directly counters Lab 11 (Malicious File Upload / .php / .phtml Webshell):
1. Strict allowlist of safe document extensions (.pdf, .png, .jpg, .jpeg).
2. Rejects double extensions or executable patterns (.php, .phtml, .exe, .sh, .ps1).
3. Verifies magic bytes (file header signature) instead of trusting Content-Type.
4. Enforces 5 MiB maximum file size.
5. Saves using a randomized UUID filename strictly outside the webroot.
"""

from __future__ import annotations

import uuid
from pathlib import Path

from app.config import ALLOWED_UPLOAD_EXTENSIONS, MAX_UPLOAD_BYTES, UPLOADS_DIR

FORBIDDEN_SUBSTRINGS = (".php", ".phtml", ".phar", ".asp", ".aspx", ".jsp", ".exe", ".sh", ".ps1", ".bat", ".js", ".html", ".htm")

MAGIC_SIGNATURES = {
    ".pdf": (b"%PDF-",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
}


class UnsafeUploadError(ValueError):
    """Raised when an uploaded file fails extension, magic-byte, or size validation."""


def validate_and_save_upload(original_filename: str, content: bytes) -> tuple[str, str]:
    """
    Validate an uploaded supporting document and save it safely outside webroot.
    Returns `(stored_filename, safe_display_name)`.
    """
    if not original_filename:
        raise UnsafeUploadError("Missing filename.")

    clean_name = Path(original_filename).name  # Strip any directory traversal
    lower_name = clean_name.lower()

    for bad in FORBIDDEN_SUBSTRINGS:
        if bad in lower_name:
            raise UnsafeUploadError(f"Blocked executable/script filename pattern: {bad}")

    ext = Path(lower_name).suffix
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise UnsafeUploadError(f"Disallowed file extension '{ext}'. Allowed: PDF, PNG, JPG.")

    if len(content) == 0:
        raise UnsafeUploadError("Empty file uploaded.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise UnsafeUploadError("File exceeds maximum 5 MiB size limit.")

    # Verify magic bytes match declared extension
    expected_headers = MAGIC_SIGNATURES[ext]
    if not any(content.startswith(sig) for sig in expected_headers):
        raise UnsafeUploadError(f"File magic bytes do not match declared '{ext}' format (possible spoofed upload).")

    # Extra guard: reject embedded PHP/script tags inside otherwise valid headers
    head_sample = content[:4096].lower()
    if b"<?php" in head_sample or b"<script" in head_sample:
        raise UnsafeUploadError("Embedded script payload detected inside uploaded file.")

    stored_name = f"{uuid.uuid4().hex}{ext}"
    dest = UPLOADS_DIR / stored_name
    dest.write_bytes(content)
    return stored_name, clean_name
