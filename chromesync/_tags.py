"""Client tags: the identity of a sync entity (components/sync/base/client_tag_hash.cc)."""
from __future__ import annotations

import base64
import hashlib

from chromesync._proto.components.sync.protocol import entity_specifics_pb2, password_specifics_pb2

# base::EscapePath (base/strings/escape.cc kPathCharmap): bit set = byte is %XX-escaped.
_PATH_CHARMAP = (0xFFFFFFFF, 0xD400002D, 0x78000000, 0xB8000001, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)


def escape_path(s: str) -> str:
    return "".join(f"%{b:02X}" if _PATH_CHARMAP[b >> 5] & (1 << (b & 31)) else chr(b) for b in s.encode())


def type_field_number(name: str) -> int:
    """The EntitySpecifics field number of a data type, which is also its sync data_type_id."""
    return int(entity_specifics_pb2.EntitySpecifics.DESCRIPTOR.fields_by_name[name].number)


def client_tag_hash(type_name: str, client_tag: str) -> str:
    """base64(SHA1(EntitySpecifics with an empty `type_name` field ‖ client_tag))."""
    prefix = entity_specifics_pb2.EntitySpecifics()
    getattr(prefix, type_name).SetInParent()
    return base64.b64encode(hashlib.sha1(prefix.SerializeToString() + client_tag.encode()).digest()).decode()


def password_client_tag(d: password_specifics_pb2.PasswordSpecificsData) -> str:
    """password_manager::GetClientTag (password_proto_utils.cc)."""
    fields = (d.origin, d.username_element, d.username_value, d.password_element, d.signon_realm)
    return "|".join(escape_path(f) for f in fields)
