"""chromesync command line: saved passwords of the account signed in to the local Chrome.

  chromesync passwords list [--fingerprint FP] [--json]
  printf %s "$NEW" | chromesync passwords set --fingerprint FP     # every entry holding that value
  printf %s "$NEW" | chromesync passwords set --client-tag-hash H
  printf %s "$PW"  | chromesync passwords add --origin https://example.org/ --username me
  chromesync passwords delete --client-tag-hash H

Secrets are read from stdin (or prompted twice on a terminal), never taken as arguments and never
printed: entries are identified by origin, username, client tag hash and the 12-hex SHA-256
fingerprint of their password. Exit 0 on success, 1 when nothing matched or the server refused,
2 on usage errors.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from chromesync import ChromeProfile, Password, PasswordStore, open_passwords


def _read_secret() -> str:
    if sys.stdin.isatty():
        first, second = getpass.getpass("new password: "), getpass.getpass("again: ")
        if first != second:
            raise SystemExit("the two entries differ; nothing changed")
        value = first
    else:
        value = sys.stdin.read().rstrip("\n")
    if not value:
        raise SystemExit("empty password; nothing changed")
    return value


def _row(p: Password) -> dict[str, str]:
    return {"origin": p.origin, "username": p.username, "fingerprint": p.fingerprint,
            "client_tag_hash": p.client_tag_hash}


def _select(store: PasswordStore, a: argparse.Namespace) -> list[Password]:
    if not (a.fingerprint or a.client_tag_hash):
        raise SystemExit("give --fingerprint or --client-tag-hash")
    return store.find(fingerprint_of_password=a.fingerprint, client_tag_hash=a.client_tag_hash)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="chromesync", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", type=Path, help="Chrome profile directory (default ~/.config/google-chrome/Default)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    sub = ap.add_subparsers(dest="kind", required=True)
    pw = sub.add_parser("passwords").add_subparsers(dest="cmd", required=True)
    for name in ("list", "set", "delete"):
        p = pw.add_parser(name)
        p.add_argument("--fingerprint", help="12-hex SHA-256 prefix of the saved password")
        p.add_argument("--client-tag-hash")
    add = pw.add_parser("add")
    add.add_argument("--origin", required=True)
    add.add_argument("--username", required=True)
    a = ap.parse_args(argv)

    store = open_passwords(ChromeProfile(a.profile) if a.profile else None)
    if a.cmd == "list":
        rows = [_row(p) for p in store.find(fingerprint_of_password=a.fingerprint, client_tag_hash=a.client_tag_hash)]
        if a.json:
            print(json.dumps(rows, indent=1))
        for r in [] if a.json else rows:
            print(f"{r['fingerprint']}  {r['origin']}  {r['username']}  {r['client_tag_hash']}")
        return 0
    if a.cmd == "add":
        result = [_row(store.add(a.origin, a.username, _read_secret()))]
    else:
        targets = _select(store, a)
        if not targets:
            print("no saved password matches", file=sys.stderr)
            return 1
        if a.cmd == "set":
            value = _read_secret()
            result = [_row(store.set_password(p, value)) for p in targets]
        else:
            for t in targets:
                store.delete(t)
            result = [_row(p) for p in targets]
    if a.json:
        print(json.dumps({a.cmd: result}, indent=1))
    else:
        for r in result:
            print(f"{a.cmd}: {r['origin']}  {r['username']}  now {r['fingerprint']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
