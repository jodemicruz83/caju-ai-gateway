"""Password hashing and TOTP secret encryption at rest."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import secrets
import string

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet

_log = logging.getLogger("guardrails.portal_auth")

_ph = PasswordHasher()
_DUMMY_HASH: str | None = None

RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def password_hasher() -> PasswordHasher:
    return _ph


def dummy_password_verify() -> None:
    """Constant-time work when the user does not exist."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = _ph.hash("caju-dummy-login-timing-fill")
    try:
        _ph.verify(_DUMMY_HASH, "wrong-password-on-purpose")
    except VerifyMismatchError:
        pass


def verify_password(password_hash: str, password: str) -> bool:
    try:
        _ph.verify(password_hash, password)
        return True
    except VerifyMismatchError:
        return False


def hash_password(password: str) -> str:
    return _ph.hash(password)


def _totp_fernet_key() -> bytes:
    raw = os.environ.get("CAJU_TOTP_ENCRYPTION_KEY", "").strip()
    env = os.environ.get("CAJU_ENV", "dev").strip().lower()
    if not raw:
        if env != "dev":
            raise RuntimeError("CAJU_TOTP_ENCRYPTION_KEY is required when CAJU_ENV is not dev")
        _log.warning(
            "CAJU_TOTP_ENCRYPTION_KEY is unset; using dev-only derived key (not for production)"
        )
        raw = "dev-totp-encryption-key-not-for-production"
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_totp_secret(secret: str) -> str:
    f = Fernet(_totp_fernet_key())
    return f.encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_totp_secret(ciphertext: str) -> str:
    f = Fernet(_totp_fernet_key())
    return f.decrypt(ciphertext.encode("ascii")).decode("utf-8")


def generate_recovery_code() -> str:
    part = lambda n: "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(n))
    return f"{part(4)}-{part(4)}"