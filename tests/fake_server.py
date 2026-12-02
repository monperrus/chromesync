"""An in-memory Chrome Sync server, enough for GetUpdates and Commit of one account."""
from __future__ import annotations

import base64
from urllib.parse import parse_qs, urlparse

from chromesync._nigori import Nigori
from chromesync._proto.components.sync.protocol import nigori_specifics_pb2, sync_entity_pb2, sync_pb2
from chromesync.passwords import NIGORI

VAULT_KEY = b"\x01" * 32


class FakeServer:
    def __init__(self, page_size: int = 2) -> None:
        self.page_size = page_size
        self.version = 1000
        self.entities: dict[str, sync_entity_pb2.SyncEntity] = {}
        self.data_key = Nigori.derive_pbkdf2(b"data key")
        bag = nigori_specifics_pb2.NigoriKeyBag()
        k = bag.key.add()
        k.encryption_key, k.mac_key = self.data_key.encryption_key, self.data_key.mac_key
        vault = Nigori.derive_pbkdf2(base64.b64encode(VAULT_KEY))
        root = sync_entity_pb2.SyncEntity(id_string="nigori-root", version=1)
        root.specifics.nigori.passphrase_type = 5
        root.specifics.nigori.encryption_keybag.key_name = vault.key_name()
        root.specifics.nigori.encryption_keybag.blob = vault.encrypt(bag.SerializeToString())
        self.entities[root.id_string] = root
        self.requests: list[sync_pb2.ClientToServerMessage] = []
        self.clients: set[str] = set()

    def __call__(self, url: str, body: bytes, headers: dict[str, str]) -> bytes:
        assert headers["Authorization"] == "Bearer TOKEN"
        msg = sync_pb2.ClientToServerMessage.FromString(body)
        self.requests.append(msg)
        client = parse_qs(urlparse(url).query)["client_id"][0]
        first = client not in self.clients
        self.clients.add(client)
        resp = sync_pb2.ClientToServerResponse(store_birthday="bday", error_code=0)
        if not first and msg.store_birthday != "bday":
            resp.error_code = 2  # NOT_MY_BIRTHDAY
        elif msg.message_contents == sync_pb2.ClientToServerMessage.GET_UPDATES:
            marker = msg.get_updates.from_progress_marker[0]
            type_field = "nigori" if marker.data_type_id == NIGORI else "password"
            start = int(marker.token or b"0")
            matching = sorted((e for e in self.entities.values() if e.specifics.HasField(type_field)),
                              key=lambda e: e.version)
            page = matching[start:start + self.page_size]
            resp.get_updates.entries.extend(page)
            resp.get_updates.changes_remaining = max(0, len(matching) - start - len(page))
            pm = resp.get_updates.new_progress_marker.add()
            pm.data_type_id, pm.token = marker.data_type_id, str(start + len(page)).encode()
        else:
            for e in msg.commit.entries:
                r = resp.commit.entryresponse.add()
                current = self.entities.get(e.id_string)
                if (current is None and e.version != 0) or (current is not None and current.version != e.version):
                    r.response_type = sync_pb2.CommitResponse.CONFLICT
                    continue
                self.version += 1
                stored = sync_entity_pb2.SyncEntity()
                stored.CopyFrom(e)
                stored.version = self.version
                self.entities[e.id_string] = stored
                r.response_type, r.id_string, r.version = sync_pb2.CommitResponse.SUCCESS, e.id_string, self.version
        return bytes(resp.SerializeToString())
