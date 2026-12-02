"""CLI against the in-memory server: secrets only via stdin, never printed."""
from __future__ import annotations

import io
import json

import pytest
from fake_server import VAULT_KEY, FakeServer

from chromesync import PasswordStore, SyncClient, cli, fingerprint


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> FakeServer:
    srv = FakeServer()
    monkeypatch.setattr(cli, "open_passwords", lambda profile=None: PasswordStore.open(
        SyncClient("TOKEN", "me@example.org", post=srv), trusted_vault_keys=[VAULT_KEY]))
    return srv


def run(argv: list[str], stdin: str, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = cli.main(argv)
    return code, capsys.readouterr().out


def test_add_set_list_delete(server: FakeServer, monkeypatch: pytest.MonkeyPatch,
                             capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["passwords", "add", "--origin", "https://a.example/", "--username", "me"], "old-secret\n",
               monkeypatch, capsys)[0] == 0
    code, out = run(["--json", "passwords", "set", "--fingerprint", fingerprint("old-secret")], "new-secret",
                    monkeypatch, capsys)
    assert code == 0 and "secret" not in out
    assert json.loads(out)["set"][0]["fingerprint"] == fingerprint("new-secret")
    code, out = run(["--json", "passwords", "list"], "", monkeypatch, capsys)
    row, = json.loads(out)
    code, _ = run(["passwords", "delete", "--client-tag-hash", row["client_tag_hash"]], "", monkeypatch, capsys)
    assert code == 0
    assert json.loads(run(["--json", "passwords", "list"], "", monkeypatch, capsys)[1]) == []


def test_no_match_exits_1(server: FakeServer, monkeypatch: pytest.MonkeyPatch,
                          capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["passwords", "set", "--fingerprint", "000000000000"], "x", monkeypatch, capsys)[0] == 1


def test_empty_stdin_changes_nothing(server: FakeServer, monkeypatch: pytest.MonkeyPatch,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        run(["passwords", "add", "--origin", "https://a.example/", "--username", "me"], "", monkeypatch, capsys)
    assert run(["--json", "passwords", "list"], "", monkeypatch, capsys)[1].strip() == "[]"
