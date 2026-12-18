"""Read what a local Chrome profile knows about its sync account: token, account, trusted-vault keys."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path

from chromesync._oscrypt import OSCrypt, keyring_password
from chromesync._proto.components.trusted_vault.proto import local_trusted_vault_pb2

DEFAULT_USER_DATA_DIR = Path.home() / ".config" / "google-chrome"
DEFAULT_BINARY = Path("/opt/google/chrome/chrome")
# Google Chrome's OAuth client id. Its secret is not shipped here: it is found in the installed binary
# as the 24-character token whose SHA-256 is _SECRET_SHA256.
CHROME_CLIENT_ID = "77185425430.apps.googleusercontent.com"
_SECRET_SHA256 = "05d9d0c04b7f1d1db0fe1e217c794a62d0a7e1a0e099aafcdded05d2465c4df4"
_TOKEN_NUL = re.compile(rb"(?<=\x00)[A-Za-z0-9_-]{24}(?=\x00)")
_TOKEN_ANY = re.compile(rb"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{24}(?![A-Za-z0-9_-])")


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    client_secret: str


def find_secret(data: bytes, sha256_hex: str = _SECRET_SHA256) -> str | None:
    """The 24-character token in data whose SHA-256 is sha256_hex (NUL-delimited strings first: fast)."""
    for pattern in (_TOKEN_NUL, _TOKEN_ANY):
        for m in pattern.finditer(data):
            if hashlib.sha256(m.group()).hexdigest() == sha256_hex:
                return m.group().decode()
    return None


def chrome_oauth_client(binary: Path = DEFAULT_BINARY) -> OAuthClient:
    """Google Chrome's OAuth client, its secret read from the installed Chrome binary."""
    secret = find_secret(binary.read_bytes())
    if secret is None:
        raise LookupError(f"Chrome's OAuth client secret not found in {binary}")
    return OAuthClient(CHROME_CLIENT_ID, secret)


def _query(db: Path, sql: str) -> list[tuple[object, ...]]:
    """Read a Chrome sqlite file through a copy: Chrome holds it open and locked."""
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / db.name
        shutil.copy(db, copy)
        con = sqlite3.connect(copy)
        try:
            return con.execute(sql).fetchall()
        finally:
            con.close()


class ChromeProfile:
    """A Chrome profile directory, e.g. ~/.config/google-chrome/Default."""

    def __init__(self, path: Path | str | None = None, keyring_application: str = "chrome",
                 oscrypt: OSCrypt | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_USER_DATA_DIR / "Default"
        self._oscrypt = oscrypt
        self._keyring_application = keyring_application

    @property
    def oscrypt(self) -> OSCrypt:
        if self._oscrypt is None:
            self._oscrypt = OSCrypt(keyring_password(self._keyring_application))
        return self._oscrypt

    def account_email(self) -> str:
        prefs = json.loads((self.path / "Preferences").read_text())
        return str(prefs["google"]["services"]["last_username"])

    def account_id(self) -> str | None:
        """Gaia id of the account Chrome syncs with (Preferences google.services.account_id), if set."""
        prefs = json.loads((self.path / "Preferences").read_text())
        value = prefs.get("google", {}).get("services", {}).get("account_id")
        return str(value) if value else None

    def refresh_token(self) -> str:
        """The sync account's OAuth refresh token (Web Data, table token_service).

        Chrome keeps one token per Google account signed in to the browser (service
        ``AccountId-<gaia id>``); the sync account is the one named in Preferences. A profile without
        that preference must hold exactly one token.
        """
        rows = _query(self.path / "Web Data", "SELECT service, encrypted_token FROM token_service")
        tokens = {str(s): bytes(t) for s, t in rows if str(s).startswith("AccountId-")}  # type: ignore[call-overload]
        account = self.account_id()
        if account is not None:
            if f"AccountId-{account}" not in tokens:
                raise LookupError(f"no token for the sync account {account} ({len(tokens)} account tokens)")
            chosen = tokens[f"AccountId-{account}"]
        elif len(tokens) == 1:
            chosen = next(iter(tokens.values()))
        else:
            raise LookupError(f"expected one signed-in account token, found {len(tokens)}")
        return self.oscrypt.decrypt(chosen).decode()

    def trusted_vault_keys(self) -> list[bytes]:
        """Keys of the account's trusted vault ("on-device encryption"), oldest first."""
        content = local_trusted_vault_pb2.LocalTrustedVaultFileContent.FromString(
            (self.path / "trusted_vault.pb").read_bytes())
        raw = content.serialized_local_trusted_vault
        vault = local_trusted_vault_pb2.LocalTrustedVault.FromString(
            raw.encode("latin-1") if isinstance(raw, str) else raw)
        return [k.key_material for user in vault.user for k in user.vault_key]

    def local_passwords(self) -> list[tuple[str, str, bytes]]:
        """(origin_url, username, password) rows of the profile's local password store."""
        rows = _query(self.path / "Login Data", "SELECT origin_url, username_value, password_value FROM logins")
        return [(str(o), str(u), self.oscrypt.decrypt(bytes(p)) if p else b"")  # type: ignore[call-overload]
                for o, u, p in rows]
