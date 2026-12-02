"""Chrome's OSCrypt on Linux: how it encrypts tokens, passwords and cookies at rest."""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_IV = b" " * 16


def derive_key(password: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password, b"saltysalt", 1, 16)


def keyring_password(application: str = "chrome") -> bytes:
    """The "<Browser> Safe Storage" secret Chrome keeps in the Secret Service (libsecret backend)."""
    import secretstorage

    conn = secretstorage.dbus_init()
    for col in secretstorage.get_all_collections(conn):
        if col.is_locked():
            continue
        for item in col.search_items({"application": application}):
            if item.get_label().endswith("Safe Storage"):
                return bytes(item.get_secret())
    raise LookupError(f"no unlocked Safe Storage secret for application {application!r}")


class OSCrypt:
    """v10 (fixed "peanuts" key) and v11 (keyring key) AES-128-CBC blobs."""

    def __init__(self, v11_password: bytes | None) -> None:
        self.keys = {b"v10": derive_key(b"peanuts")}
        if v11_password is not None:
            self.keys[b"v11"] = derive_key(v11_password)

    def decrypt(self, blob: bytes) -> bytes:
        key = self.keys.get(bytes(blob[:3]))
        if key is None:
            raise ValueError(f"unsupported OSCrypt version {bytes(blob[:3])!r}")
        dec = Cipher(algorithms.AES(key), modes.CBC(_IV)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(dec.update(bytes(blob[3:])) + dec.finalize()) + unpadder.finalize()

    def encrypt(self, plaintext: bytes, version: bytes = b"v11") -> bytes:
        padder = padding.PKCS7(128).padder()
        enc = Cipher(algorithms.AES(self.keys[version]), modes.CBC(_IV)).encryptor()
        return version + enc.update(padder.update(plaintext) + padder.finalize()) + enc.finalize()
