"""Nigori: the symmetric encryption of Chrome Sync (components/sync/model/crypto/nigori.cc)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# PBKDF2 salt, historically PBKDF2_HMAC_SHA1(Ns("dummy") + Ns("localhost"), "saltsalt", 1001, 128).
_SALT = bytes.fromhex("c7cafb23ec2a9d4c035a90aeed8ba498")
_PASSWORD_TYPE = 1  # Nigori::Type::Password


class Nigori:
    """A pair of AES-128 encryption and HMAC-SHA256 keys."""

    def __init__(self, encryption_key: bytes, mac_key: bytes) -> None:
        if len(encryption_key) != 16 or len(mac_key) != 16:
            raise ValueError("Nigori keys are 16 bytes")
        self.encryption_key, self.mac_key = encryption_key, mac_key

    @classmethod
    def derive_pbkdf2(cls, password: bytes) -> Nigori:
        """Keys for keystore and trusted-vault passphrases (and old custom passphrases)."""
        return cls(hashlib.pbkdf2_hmac("sha1", password, _SALT, 1003, 16),
                   hashlib.pbkdf2_hmac("sha1", password, _SALT, 1004, 16))

    @classmethod
    def derive_scrypt(cls, password: bytes, salt: bytes) -> Nigori:
        """Keys for custom passphrases (scrypt N=8192, r=8, p=11)."""
        keys = hashlib.scrypt(password, salt=salt, n=8192, r=8, p=11, maxmem=64 * 1024 * 1024, dklen=32)
        return cls(keys[:16], keys[16:])

    def _cbc_encrypt(self, iv: bytes, data: bytes) -> bytes:
        padder = padding.PKCS7(128).padder()
        enc = Cipher(algorithms.AES(self.encryption_key), modes.CBC(iv)).encryptor()
        return enc.update(padder.update(data) + padder.finalize()) + enc.finalize()

    def key_name(self) -> str:
        """Permute[Kenc,Kmac](Password || "nigori-key"): how records name the key that encrypted them."""
        stream = struct.pack(">II", 4, _PASSWORD_TYPE) + struct.pack(">I", 10) + b"nigori-key"
        ct = self._cbc_encrypt(bytes(16), stream)
        return base64.b64encode(ct + hmac.new(self.mac_key, ct, "sha256").digest()).decode()

    def encrypt(self, plaintext: bytes) -> str:
        """base64(IV ‖ AES-CBC ‖ HMAC-SHA256(ciphertext)); the MAC form every Chrome version accepts."""
        iv = os.urandom(16)
        ct = self._cbc_encrypt(iv, plaintext)
        return base64.b64encode(iv + ct + hmac.new(self.mac_key, ct, "sha256").digest()).decode()

    def decrypt(self, blob: str) -> bytes:
        """Inverse of encrypt; also accepts the newer MAC over IV ‖ ciphertext. Raises ValueError."""
        raw = base64.b64decode(blob)
        if len(raw) < 64:
            raise ValueError("Nigori blob too short")
        iv, ct, tag = raw[:16], raw[16:-32], raw[-32:]
        if not (hmac.compare_digest(hmac.new(self.mac_key, raw[:-32], "sha256").digest(), tag)
                or hmac.compare_digest(hmac.new(self.mac_key, ct, "sha256").digest(), tag)):
            raise ValueError("Nigori MAC mismatch")
        dec = Cipher(algorithms.AES(self.encryption_key), modes.CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(dec.update(ct) + dec.finalize()) + unpadder.finalize()
