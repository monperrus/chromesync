#!/usr/bin/env python3
"""Live end-to-end check on the real account of the local Chrome: add, change, delete a test login.

Each step is committed to the sync server and then awaited in the running Chrome's local
`Login Data` (Chrome must be running and signed in). Leaves no test entry behind.
Exit 0 when all three steps reached Chrome, 1 otherwise.
"""
from __future__ import annotations

import secrets
import sys
import time

from chromesync import ChromeProfile, fingerprint, open_passwords

ORIGIN, USER = "https://chromesync-live-test.invalid/", "chromesync-test"


def wait(profile: ChromeProfile, want: str | None, timeout: float = 300) -> float:
    t0 = time.time()
    while time.time() - t0 < timeout:
        held = [fingerprint(p) for o, u, p in profile.local_passwords() if o == ORIGIN and u == USER]
        if (want is None and not held) or want in held:
            return time.time() - t0
        time.sleep(5)
    raise TimeoutError(f"Chrome did not reach {want or 'deletion'} in {timeout:.0f}s")


def main() -> int:
    profile = ChromeProfile()
    store = open_passwords(profile)
    for stale in store.find():
        if stale.origin == ORIGIN:
            store.delete(stale)
    try:
        p = store.add(ORIGIN, USER, secrets.token_urlsafe(18))
        print(f"add: reached Chrome in {wait(profile, p.fingerprint):.0f}s")
        p = store.set_password(p, secrets.token_urlsafe(18))
        print(f"set: reached Chrome in {wait(profile, p.fingerprint):.0f}s")
        store.delete(p)
        print(f"delete: reached Chrome in {wait(profile, None):.0f}s")
    except TimeoutError as e:
        print(e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
