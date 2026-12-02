"""chromesync: a Chrome Sync protocol client, starting with saved passwords.

    from chromesync import open_passwords
    store = open_passwords()                      # the local Chrome profile's account
    for p in store.find(fingerprint_of_password="f52fbd32b2b3"):
        store.set_password(p, new_value)          # Chrome downloads it within seconds
"""
from __future__ import annotations

from pathlib import Path

from chromesync._client import CommitError, SyncClient, SyncError, access_token
from chromesync._nigori import Nigori
from chromesync._profile import ChromeProfile, OAuthClient, chrome_oauth_client
from chromesync.passwords import KeyBag, Password, PasswordStore, fingerprint

__all__ = ["ChromeProfile", "CommitError", "KeyBag", "Nigori", "OAuthClient", "Password", "PasswordStore",
           "SyncClient", "SyncError", "access_token", "chrome_oauth_client", "fingerprint", "open_client",
           "open_passwords"]


def open_client(profile: ChromeProfile | None = None, binary: Path | None = None) -> SyncClient:
    """A SyncClient authenticated as the account signed in to a local Chrome profile."""
    profile = profile or ChromeProfile()
    oauth = chrome_oauth_client(binary) if binary else chrome_oauth_client()
    token = access_token(profile.refresh_token(), oauth.client_id, oauth.client_secret)
    return SyncClient(token, profile.account_email())


def open_passwords(profile: ChromeProfile | None = None, binary: Path | None = None,
                   custom_passphrase: str | None = None) -> PasswordStore:
    """The saved passwords of the account signed in to a local Chrome profile."""
    profile = profile or ChromeProfile()
    client = open_client(profile, binary)
    vault = profile.trusted_vault_keys() if (profile.path / "trusted_vault.pb").exists() else []
    return PasswordStore.open(client, trusted_vault_keys=vault, custom_passphrase=custom_passphrase)
