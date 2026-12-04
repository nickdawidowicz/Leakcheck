"""Pwned Passwords check using k-anonymity.

Only the first 5 hex chars of the SHA-1 hash leave your machine. The full
hash and the password never do; matching happens locally.
"""
from __future__ import annotations

import hashlib
import urllib.request
from typing import Callable

API = "https://api.pwnedpasswords.com/range/"
UA = "leakcheck/0.1 (open-source)"


class LookupFailed(Exception):
    pass


def sha1_upper(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def http_fetch(prefix: str, timeout: int = 10) -> str:
    req = urllib.request.Request(API + prefix, headers={"User-Agent": UA, "Add-Padding": "true"})
    try:
        return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8")
    except Exception as e:  # noqa: BLE001
        raise LookupFailed(f"{type(e).__name__}: {e}") from e


def parse_range(text: str, suffix: str) -> int:
    for line in text.splitlines():
        s, _, c = line.partition(":")
        if s.strip().upper() == suffix:
            try:
                return int(c.strip())
            except ValueError:
                return 0
    return 0  # padding rows have count 0 and are ignored too


def times_pwned(password: str, fetch: Callable[[str], str] = http_fetch) -> int:
    h = sha1_upper(password)
    return parse_range(fetch(h[:5]), h[5:])
