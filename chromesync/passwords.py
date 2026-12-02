"""Saved passwords of a Chrome Sync account: list, add, change, delete on the server."""
from __future__ import annotations

import base64
import hashlib
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from chromesync._client import SyncClient
from chromesync._nigori import Nigori
from chromesync._proto.components.sync.protocol import (
    nigori_specifics_pb2,
    password_specifics_pb2,
    sync_entity_pb2,
)
from chromesync._tags import client_tag_hash, password_client_tag, type_field_number

PASSWORDS = type_field_number("password")
NIGORI = type_field_number("nigori")
_WINDOWS_EPOCH_OFFSET_S = 11_644_473_600


def windows_epoch_micros(t: float | None = None) -> int:
    """Chrome's timestamp: microseconds since 1601-01-01."""
    return int(((time.time() if t is None else t) + _WINDOWS_EPOCH_OFFSET_S) * 1_000_000)


def fingerprint(secret: bytes | str) -> str:
    """First 12 hex digits of SHA-256: identifies a secret without revealing it."""
    return hashlib.sha256(secret.encode() if isinstance(secret, str) else secret).hexdigest()[:12]


class KeyBag(dict[str, Nigori]):
    """The account's Nigori keys, by key name."""

    @classmethod
    def from_nigori(cls, nigori: nigori_specifics_pb2.NigoriSpecifics, *,
                    trusted_vault_keys: Sequence[bytes] = (),
                    keystore_keys: Sequence[bytes] = (),
                    custom_passphrase: str | None = None) -> KeyBag:
        """Open the server's encryption_keybag with whichever secret the passphrase type needs."""
        candidates = [Nigori.derive_pbkdf2(base64.b64encode(k)) for k in (*trusted_vault_keys, *keystore_keys)]
        if custom_passphrase is not None:
            if nigori.custom_passphrase_key_derivation_method == 2:  # SCRYPT_8192_8_11
                salt = base64.b64decode(nigori.custom_passphrase_key_derivation_salt)
                candidates.append(Nigori.derive_scrypt(custom_passphrase.encode(), salt))
            else:
                candidates.append(Nigori.derive_pbkdf2(custom_passphrase.encode()))
        bag = nigori.encryption_keybag
        for key in candidates:
            if key.key_name() == bag.key_name:
                keys = nigori_specifics_pb2.NigoriKeyBag.FromString(key.decrypt(bag.blob))
                out = cls()
                for k in keys.key:
                    n = Nigori(k.encryption_key, k.mac_key)
                    out[n.key_name()] = n
                return out
        raise LookupError("none of the given secrets opens the account's key bag")


@dataclass
class Password:
    """One saved password: the server entity and its decrypted data."""

    entity: sync_entity_pb2.SyncEntity
    data: password_specifics_pb2.PasswordSpecificsData

    @property
    def client_tag_hash(self) -> str:
        return str(self.entity.client_tag_hash)

    @property
    def origin(self) -> str:
        return str(self.data.origin)

    @property
    def username(self) -> str:
        return str(self.data.username_value)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.data.password_value)


class PasswordStore:
    """The PASSWORDS data type of one account, read and written through a SyncClient."""

    def __init__(self, client: SyncClient, keys: KeyBag) -> None:
        self.client, self.keys = client, keys

    @classmethod
    def open(cls, client: SyncClient, **secrets: object) -> PasswordStore:
        """Fetch the account's Nigori node and open its key bag (secrets: see KeyBag.from_nigori)."""
        nodes = client.get_updates(NIGORI, need_encryption_key=True)
        nigori = next(e.specifics.nigori for e in nodes.entities if e.specifics.HasField("nigori"))
        if "keystore_keys" not in secrets:
            secrets["keystore_keys"] = nodes.encryption_keys
        return cls(client, KeyBag.from_nigori(nigori, **secrets))  # type: ignore[arg-type]

    def _decrypt(self, entity: sync_entity_pb2.SyncEntity) -> Password:
        enc = entity.specifics.password.encrypted
        return Password(entity, password_specifics_pb2.PasswordSpecificsData.FromString(
            self.keys[enc.key_name].decrypt(enc.blob)))

    def all(self) -> list[Password]:
        """Every live saved password, decrypted."""
        return [self._decrypt(e) for e in self.client.get_updates(PASSWORDS).entities
                if not e.deleted and e.specifics.HasField("password")]

    def find(self, *, fingerprint_of_password: str | None = None, client_tag_hash: str | None = None) -> list[Password]:
        return [p for p in self.all()
                if (fingerprint_of_password is None or p.fingerprint == fingerprint_of_password)
                and (client_tag_hash is None or p.client_tag_hash == client_tag_hash)]

    def _current_key(self) -> str:
        if len(self.keys) == 1:
            return next(iter(self.keys))
        # the key the newest record was written with is the default encryption key
        newest = max((e for e in self.client.get_updates(PASSWORDS).entities if e.specifics.HasField("password")),
                     key=lambda e: e.version, default=None)
        if newest is None:
            raise LookupError("cannot tell the account's current encryption key")
        return str(newest.specifics.password.encrypted.key_name)

    def set_password(self, password: Password, new_value: str) -> Password:
        """Change one saved password on the server; returns it as committed."""
        data = password_specifics_pb2.PasswordSpecificsData()
        data.CopyFrom(password.data)
        data.password_value = new_value
        data.date_password_modified_windows_epoch_micros = windows_epoch_micros()
        old = password.entity
        entity = sync_entity_pb2.SyncEntity(id_string=old.id_string, version=old.version, name=old.name,
                                            client_tag_hash=old.client_tag_hash, ctime=old.ctime,
                                            mtime=int(time.time() * 1000), deleted=False)
        entity.specifics.CopyFrom(old.specifics)  # keeps unencrypted metadata and the notes backup
        key_name = old.specifics.password.encrypted.key_name
        entity.specifics.password.encrypted.blob = self.keys[key_name].encrypt(data.SerializeToString())
        reply = self.client.commit(entity)
        entity.version = reply.version
        return Password(entity, data)

    def add(self, origin: str, username: str, value: str, signon_realm: str | None = None) -> Password:
        """Save a new password for a web form login."""
        now = time.time()
        data = password_specifics_pb2.PasswordSpecificsData(
            scheme=0, signon_realm=signon_realm or origin, origin=origin, action=origin,
            username_element="", username_value=username, password_element="", password_value=value,
            date_created=windows_epoch_micros(now),
            date_password_modified_windows_epoch_micros=windows_epoch_micros(now),
            blacklisted=False, type=0, times_used=0)
        entity = sync_entity_pb2.SyncEntity(
            id_string=str(uuid.uuid4()), version=0, name="encrypted", deleted=False,
            client_tag_hash=client_tag_hash("password", password_client_tag(data)),
            ctime=int(now * 1000), mtime=int(now * 1000))
        key_name = self._current_key()
        spec = entity.specifics.password
        spec.encrypted.key_name = key_name
        spec.encrypted.blob = self.keys[key_name].encrypt(data.SerializeToString())
        spec.unencrypted_metadata.url = data.signon_realm
        spec.unencrypted_metadata.blacklisted = False
        reply = self.client.commit(entity)
        entity.id_string, entity.version = reply.id_string or entity.id_string, reply.version
        return Password(entity, data)

    def delete(self, password: Password) -> None:
        old = password.entity
        entity = sync_entity_pb2.SyncEntity(id_string=old.id_string, version=old.version, name=old.name,
                                            client_tag_hash=old.client_tag_hash, deleted=True,
                                            mtime=int(time.time() * 1000))
        entity.specifics.password.SetInParent()
        self.client.commit(entity)
