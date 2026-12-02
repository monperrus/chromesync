"""PasswordStore against the in-memory server: add, list, change, delete, conflicts."""
from __future__ import annotations

import pytest
from fake_server import VAULT_KEY, FakeServer

from chromesync import CommitError, PasswordStore, SyncClient, SyncError, fingerprint
from chromesync._tags import client_tag_hash, password_client_tag


@pytest.fixture
def server() -> FakeServer:
    return FakeServer()


def store(server: FakeServer, keys: list[bytes] | None = None) -> PasswordStore:
    return PasswordStore.open(SyncClient("TOKEN", "me@example.org", post=server),
                              trusted_vault_keys=[VAULT_KEY] if keys is None else keys)


def test_add_list_set_delete(server: FakeServer) -> None:
    s = store(server)
    for i in range(3):  # more than one page
        s.add(f"https://site{i}.example/", "me", f"old-{i}")
    listed = s.all()
    assert sorted(p.origin for p in listed) == [f"https://site{i}.example/" for i in range(3)]
    target, = s.find(fingerprint_of_password=fingerprint("old-1"))
    assert target.client_tag_hash == client_tag_hash("password", password_client_tag(target.data))

    s.set_password(target, "new-1")
    fresh = store(server)  # a second client sees the change
    assert [p.origin for p in fresh.find(fingerprint_of_password=fingerprint("new-1"))] == ["https://site1.example/"]
    assert fresh.find(fingerprint_of_password=fingerprint("old-1")) == []
    changed, = fresh.find(client_tag_hash=target.client_tag_hash)
    assert changed.data.date_password_modified_windows_epoch_micros > target.data.date_created
    assert changed.entity.specifics.password.unencrypted_metadata.url == "https://site1.example/"

    fresh.delete(changed)
    assert sorted(p.origin for p in store(server).all()) == ["https://site0.example/", "https://site2.example/"]


def test_stale_version_is_a_conflict(server: FakeServer) -> None:
    s = store(server)
    p = s.add("https://a.example/", "me", "v1")
    s.set_password(p, "v2")  # p still carries the version before this change
    with pytest.raises(CommitError, match="CONFLICT"):
        s.set_password(p, "v3")


def test_wrong_vault_key_cannot_open(server: FakeServer) -> None:
    with pytest.raises(LookupError):
        store(server, keys=[b"\x02" * 32])


def test_birthday_is_sent_back_and_errors_raise(server: FakeServer) -> None:
    c = SyncClient("TOKEN", "me@example.org", post=server)
    PasswordStore.open(c, trusted_vault_keys=[VAULT_KEY])
    assert c.store_birthday == "bday"
    assert all(m.store_birthday == "bday" for m in server.requests[1:])
    c.store_birthday = "stale"
    with pytest.raises(SyncError) as e:
        PasswordStore.open(c, trusted_vault_keys=[VAULT_KEY])
    assert e.value.code == 2
