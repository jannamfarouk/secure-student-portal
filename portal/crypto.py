"""Cryptography (Security Requirement D).

* Sensitive field encryption at rest with AES-256-GCM (authenticated
  encryption). The selected field is the student's National ID.
* Password storage with Argon2id - passwords are *hashed*, never encrypted.

The AES key never lives in the database or in source code. It is loaded
from the PORTAL_ENC_KEY environment variable or from a file named by
PORTAL_ENC_KEY_FILE. Generate one with:

    python -m portal.crypto
"""
import base64
import binascii
import os
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32          # 256-bit key -> AES-256
NONCE_BYTES = 12        # 96-bit nonce, the size GCM is designed for
FORMAT_VERSION = b"\x01"


class CryptoConfigError(RuntimeError):
    """The encryption key is missing or malformed."""


class DecryptionError(Exception):
    """Ciphertext was tampered with, swapped between records, or the key is wrong."""


def generate_key():
    """Return a new random 256-bit key, base64-encoded."""
    return base64.urlsafe_b64encode(secrets.token_bytes(KEY_BYTES)).decode()


def load_key():
    """Load the AES key from the environment (or a key file), never from the DB."""
    raw = os.environ.get("PORTAL_ENC_KEY")
    key_file = os.environ.get("PORTAL_ENC_KEY_FILE")
    if not raw and key_file:
        try:
            with open(key_file, "r", encoding="ascii") as fh:
                raw = fh.read().strip()
        except OSError as exc:
            raise CryptoConfigError(f"Cannot read PORTAL_ENC_KEY_FILE: {exc}") from None
    if not raw:
        raise CryptoConfigError(
            "No encryption key configured. Set PORTAL_ENC_KEY (or PORTAL_ENC_KEY_FILE). "
            "Generate one with: python -m portal.crypto"
        )
    try:
        key = base64.urlsafe_b64decode(raw.encode())
    except (binascii.Error, ValueError):
        raise CryptoConfigError("Encryption key is not valid base64.") from None
    if len(key) != KEY_BYTES:
        raise CryptoConfigError(f"Encryption key must decode to {KEY_BYTES} bytes (AES-256).")
    return key


class FieldCipher:
    """AES-256-GCM encryption for individual database fields.

    Stored format (base64): version(1) || nonce(12) || ciphertext+tag.
    The record's context (e.g. "students.national_id:S2026001") is bound as
    Associated Data, so a ciphertext copied into another row fails to decrypt.
    """

    def __init__(self, key):
        if len(key) != KEY_BYTES:
            raise CryptoConfigError("AES-256 requires a 32-byte key.")
        self._aead = AESGCM(key)

    def encrypt(self, plaintext, context):
        if plaintext is None or plaintext == "":
            return None
        nonce = os.urandom(NONCE_BYTES)  # fresh random nonce for every encryption
        ct = self._aead.encrypt(nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
        return base64.b64encode(FORMAT_VERSION + nonce + ct).decode("ascii")

    def decrypt(self, token, context):
        if not token:
            return None
        try:
            blob = base64.b64decode(token.encode("ascii"), validate=True)
        except (binascii.Error, ValueError):
            raise DecryptionError("Malformed ciphertext") from None
        if len(blob) < 1 + NONCE_BYTES + 16 or blob[:1] != FORMAT_VERSION:
            raise DecryptionError("Unsupported ciphertext format")
        nonce, ct = blob[1:1 + NONCE_BYTES], blob[1 + NONCE_BYTES:]
        try:
            return self._aead.decrypt(nonce, ct, context.encode("utf-8")).decode("utf-8")
        except InvalidTag:
            raise DecryptionError("Authentication tag check failed") from None


# --- Password hashing (Argon2id) -------------------------------------------

_hasher = PasswordHasher()  # argon2-cffi defaults to Argon2id with RFC 9106 parameters
# Pre-computed hash used to spend the same time when an account does not
# exist, so login timing does not reveal which emails are registered.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password):
    return _hasher.hash(password)


def verify_password(stored_hash, password):
    """Return True if the password matches. Constant-ish time for unknown users."""
    try:
        return _hasher.verify(stored_hash or _DUMMY_HASH, password) and stored_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash):
    return _hasher.check_needs_rehash(stored_hash)


if __name__ == "__main__":
    print(generate_key())
