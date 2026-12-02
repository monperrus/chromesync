"""The Chrome Sync wire protocol: protobuf over HTTPS (components/sync/engine/net)."""
from __future__ import annotations

import base64
import json
import os
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from chromesync._proto.components.sync.protocol import sync_entity_pb2, sync_pb2

SYNC_URL = "https://clients4.google.com/chrome-sync/command/"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/chromesync"
PROTOCOL_VERSION = 99
_PERIODIC = 4  # SyncEnums.GetUpdatesOrigin.PERIODIC

# (url, body, headers) -> response body
Transport = Callable[[str, bytes, dict[str, str]], bytes]


def http_post(url: str, body: bytes, headers: dict[str, str]) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=60) as r:
        return bytes(r.read())


def access_token(refresh_token: str, client_id: str, client_secret: str, post: Transport = http_post) -> str:
    """Exchange a refresh token for a chromesync access token."""
    body = urllib.parse.urlencode({"client_id": client_id, "client_secret": client_secret,
                                   "grant_type": "refresh_token", "refresh_token": refresh_token,
                                   "scope": SCOPE}).encode()
    reply = json.loads(post(TOKEN_URL, body, {"Content-Type": "application/x-www-form-urlencoded"}))
    return str(reply["access_token"])


class SyncError(RuntimeError):
    """The sync server answered with an error code."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"sync error {code}: {message}")
        self.code = code


class CommitError(RuntimeError):
    """The server refused a committed entity."""


@dataclass
class Updates:
    entities: list[sync_entity_pb2.SyncEntity]
    encryption_keys: list[bytes]
    progress_token: bytes


@dataclass
class SyncClient:
    """One sync client (cache GUID) of the account `share` (its email)."""

    access_token: str
    share: str
    post: Transport = http_post
    cache_guid: str = field(default_factory=lambda: base64.b64encode(os.urandom(16)).decode())
    store_birthday: str | None = None
    _chips: sync_pb2.ChipBag | None = None

    def send(self, msg: sync_pb2.ClientToServerMessage) -> sync_pb2.ClientToServerResponse:
        msg.share = self.share
        msg.protocol_version = PROTOCOL_VERSION
        if self.store_birthday:
            msg.store_birthday = self.store_birthday
        if self._chips is not None:
            msg.bag_of_chips.CopyFrom(self._chips)
        url = SYNC_URL + "?" + urllib.parse.urlencode({"client": "Google Chrome", "client_id": self.cache_guid})
        raw = self.post(url, msg.SerializeToString(), {"Authorization": f"Bearer {self.access_token}",
                                                         "Content-Type": "application/octet-stream"})
        resp = sync_pb2.ClientToServerResponse.FromString(raw)
        if resp.HasField("store_birthday"):
            self.store_birthday = resp.store_birthday
        if resp.HasField("new_bag_of_chips"):
            self._chips = resp.new_bag_of_chips
        if resp.error_code != 0:
            raise SyncError(resp.error_code, resp.error_message)
        return resp

    def get_updates(self, data_type_id: int, need_encryption_key: bool = False) -> Updates:
        """Every entity of one data type (follows changes_remaining)."""
        out = Updates([], [], b"")
        while True:
            msg = sync_pb2.ClientToServerMessage(message_contents=sync_pb2.ClientToServerMessage.GET_UPDATES)
            msg.get_updates.get_updates_origin = _PERIODIC
            msg.get_updates.need_encryption_key = need_encryption_key
            marker = msg.get_updates.from_progress_marker.add()
            marker.data_type_id, marker.token = data_type_id, out.progress_token
            r = self.send(msg).get_updates
            out.entities += r.entries
            out.encryption_keys += r.encryption_keys
            out.progress_token = next((m.token for m in r.new_progress_marker if m.data_type_id == data_type_id),
                                      out.progress_token)
            if r.changes_remaining == 0 or not r.entries:
                return out

    def commit(self, entity: sync_entity_pb2.SyncEntity) -> sync_pb2.CommitResponse.EntryResponse:
        """Commit one entity; returns the server's entry response (new id_string and version)."""
        msg = sync_pb2.ClientToServerMessage(message_contents=sync_pb2.ClientToServerMessage.COMMIT)
        msg.commit.cache_guid = self.cache_guid
        msg.commit.entries.add().CopyFrom(entity)
        reply = self.send(msg).commit.entryresponse[0]
        if reply.response_type != sync_pb2.CommitResponse.SUCCESS:
            raise CommitError(f"commit refused: {sync_pb2.CommitResponse.ResponseType.Name(reply.response_type)} "
                              f"{reply.error_message}")
        return reply
