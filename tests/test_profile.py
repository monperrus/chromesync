"""ChromeProfile.refresh_token picks the sync account's token among the browser's signed-in accounts."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from chromesync._oscrypt import OSCrypt
from chromesync._profile import ChromeProfile

OS = OSCrypt(b"keyring-secret")


def profile(tmp_path: Path, tokens: dict[str, bytes], account_id: str | None) -> ChromeProfile:
    services = {"last_username": "me@example.org"} | ({"account_id": account_id} if account_id else {})
    (tmp_path / "Preferences").write_text(json.dumps({"google": {"services": services}}))
    db = sqlite3.connect(tmp_path / "Web Data")
    db.execute("CREATE TABLE token_service (service TEXT, encrypted_token BLOB)")
    db.executemany("INSERT INTO token_service VALUES (?, ?)", [(s, OS.encrypt(t)) for s, t in tokens.items()])
    db.commit()
    db.close()
    return ChromeProfile(tmp_path, oscrypt=OS)


def test_sync_account_token_among_several(tmp_path: Path) -> None:
    p = profile(tmp_path, {"AccountId-111": b"sync-token", "AccountId-222": b"other-token"}, "111")
    assert p.refresh_token() == "sync-token"


def test_single_token_without_account_preference(tmp_path: Path) -> None:
    assert profile(tmp_path, {"AccountId-111": b"only"}, None).refresh_token() == "only"


def test_several_tokens_without_preference_or_missing_sync_token(tmp_path: Path) -> None:
    with pytest.raises(LookupError, match="found 2"):
        profile(tmp_path, {"AccountId-1": b"a", "AccountId-2": b"b"}, None).refresh_token()
    (tmp_path / "x").mkdir()
    with pytest.raises(LookupError, match="no token for the sync account 3"):
        profile(tmp_path / "x", {"AccountId-1": b"a"}, "3").refresh_token()
