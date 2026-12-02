# chromesync

A Python client for the Chrome Sync protocol. It reads and changes the saved passwords of a Google
account **on the sync server**, so every Chrome signed in to that account downloads the change
(within seconds for a running Chrome). Nothing is edited in Chrome's local files.

It works for accounts with on-device encryption ("trusted vault"), the default keystore encryption,
and custom sync passphrases.

## How it authenticates

chromesync acts as the Chrome installed on the same machine, for the account signed in to it:

- the OAuth refresh token Chrome stores in the profile's `Web Data` (encrypted with OSCrypt, whose key
  is the "Chrome Safe Storage" secret in the Secret Service);
- Google Chrome's OAuth client, whose secret is read from the installed binary
  (`/opt/google/chrome/chrome`) at run time; the `chromesync` scope is granted to no other client;
- for on-device encryption, the trusted-vault keys in the profile's `trusted_vault.pb`.

Linux only, Google Chrome with the libsecret password store. Use it on your own account.

## Command line

```bash
chromesync passwords list                                  # fingerprint, origin, username, client tag hash
chromesync passwords list --fingerprint f52fbd32b2b3 --json
printf %s "$NEW" | chromesync passwords set --fingerprint f52fbd32b2b3   # every entry holding that password
printf %s "$PW"  | chromesync passwords add --origin https://example.org/ --username me
chromesync passwords delete --client-tag-hash 'iNFQtRFQb+IZcn1kKUJEZDDkLs4='
```

Passwords are read from stdin (or prompted twice on a terminal); they are never arguments and never
printed. A password is identified by its fingerprint: the first 12 hex digits of its SHA-256.

## Library

```python
from chromesync import open_passwords

store = open_passwords()                        # ~/.config/google-chrome/Default
for p in store.find(fingerprint_of_password="f52fbd32b2b3"):
    store.set_password(p, new_value)
```

Lower layers: `SyncClient` (GetUpdates/Commit over HTTPS, any transport), `PasswordStore`,
`KeyBag`/`Nigori` (Chrome Sync encryption), `ChromeProfile` (local token, account and keys).

## Protocol buffers

`proto/` holds Chromium's sync `.proto` files and `chromesync/_proto/` the code generated from them,
at the commit recorded in `chromesync._proto.CHROMIUM_COMMIT`. `tools/update_protos.py` updates
both to Chromium main (needs `protoc`); `tools/update_protos.py --check` fails when Chromium main's
`.proto` files differ from `proto/`, which CI runs on every push and weekly.

## Development

```bash
uv venv && uv pip install -e '.[dev]'
.venv/bin/pytest && .venv/bin/ruff check . && .venv/bin/mypy chromesync tests
```

The crypto tests are known-answer tests copied from Chromium's own unit tests; the protocol tests run
against an in-memory sync server (`tests/fake_server.py`).

## License

MIT
