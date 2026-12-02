"""Known-answer tests against Chromium's own unit tests (commit in chromesync._proto)."""
from __future__ import annotations

import pytest

from chromesync._nigori import Nigori
from chromesync._oscrypt import OSCrypt
from chromesync._proto.components.sync.protocol import password_specifics_pb2
from chromesync._tags import client_tag_hash, escape_path, password_client_tag


def test_nigori_key_name_matches_chromium() -> None:
    # components/sync/model/crypto/nigori_unittest.cc SyncNigoriTest.GetKeyName
    assert Nigori.derive_pbkdf2(b"password").key_name() == (
        "ibGL7ymU0Si+eYCXGS6SBHPFT+JCYiB6GDOYqj6vIwEiWJ7RENSHxmIQ8Q3rXd/UnZUmFHYB+jSIbthQADXvrQ==")


def test_nigori_pbkdf2_keys_match_chromium() -> None:
    # nigori_unittest.cc CreateByDerivationShouldDeriveCorrectKeyUsingPbkdf2
    n = Nigori.derive_pbkdf2(b"hunter2")
    assert n.encryption_key.hex() == "4596bf346572497d92b2a0e2146d93c1"
    assert n.mac_key.hex() == "2292ad9db96fe590b22a58db50f6f545"


def test_nigori_roundtrip_and_tamper() -> None:
    n, other = Nigori.derive_pbkdf2(b"a"), Nigori.derive_pbkdf2(b"b")
    blob = n.encrypt(b"value")
    assert n.decrypt(blob) == b"value"
    assert n.encrypt(b"value") != blob  # random IV
    with pytest.raises(ValueError):
        other.decrypt(blob)  # known negative: wrong key


def test_nigori_accepts_mac_over_iv_and_ciphertext() -> None:
    import base64
    import hmac

    n = Nigori.derive_pbkdf2(b"a")
    raw = base64.b64decode(n.encrypt(b"value"))
    body = raw[:-32]
    newer = base64.b64encode(body + hmac.new(n.mac_key, body, "sha256").digest()).decode()
    assert n.decrypt(newer) == b"value"


def test_client_tag_hash_matches_chromium() -> None:
    # components/sync/base/client_tag_hash_unittest.cc
    assert client_tag_hash("preference", "tag1") == "iNFQtRFQb+IZcn1kKUJEZDDkLs4="
    assert client_tag_hash("autofill", "tag1") == "gO1cPZQXaM73sHOvSA+tKCKFs58="
    assert client_tag_hash("preference", "tag2") == "XYxkF7bhS4eItStFgiOIAU23swI="


def test_escape_path_escapes_colon_pipe_and_non_ascii() -> None:
    assert escape_path("https://a.b/c?d#e") == "https%3A//a.b/c%3Fd%23e"
    assert escape_path("x|y é") == "x%7Cy%20%C3%A9"
    assert escape_path("") == ""


def test_password_client_tag_layout() -> None:
    d = password_specifics_pb2.PasswordSpecificsData(origin="https://a.b/", username_element="u",
                                                     username_value="me", password_element="p",
                                                     signon_realm="https://a.b/")
    assert password_client_tag(d) == "https%3A//a.b/|u|me|p|https%3A//a.b/"


def test_oscrypt_roundtrip_and_v10() -> None:
    c = OSCrypt(b"secret")
    assert c.decrypt(c.encrypt(b"token")) == b"token"
    assert c.decrypt(c.encrypt(b"token", b"v10")) == b"token"
    with pytest.raises(ValueError):
        c.decrypt(b"v99xxxx")
    with pytest.raises(ValueError):  # known negative: v11 blob under another keyring secret
        OSCrypt(b"other").decrypt(c.encrypt(b"token"))


def test_find_secret_by_hash() -> None:
    import hashlib

    from chromesync._profile import find_secret
    token = b"Abc_def-0123456789xyzXYZ"
    digest = hashlib.sha256(token).hexdigest()
    assert find_secret(b"\x00junk\x00" + token + b"\x00more", digest) == token.decode()  # NUL-delimited
    assert find_secret(b"..." + token + b".size", digest) == token.decode()  # other delimiters
    assert find_secret(b"x" + token + b"\x00", digest) is None  # part of a longer token
    assert find_secret(b"\x00" + token[:-1] + b"Q\x00", digest) is None
