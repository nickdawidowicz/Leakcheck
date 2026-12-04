"""Email breach lookup via Have I Been Pwned v3 (needs a paid API key: HIBP_API_KEY)."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from .pwned import UA, LookupFailed

API = "https://haveibeenpwned.com/api/v3/breachedaccount/"


def http_fetch(email: str, key: str, timeout: int = 10) -> tuple[int, str]:
    url = API + urllib.parse.quote(email) + "?truncateResponse=false"
    req = urllib.request.Request(url, headers={"hibp-api-key": key, "user-agent": UA})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace") if e.fp else ""
    except Exception as e:  # noqa: BLE001
        raise LookupFailed(f"{type(e).__name__}: {e}") from e


def check_email(email: str, key: str, fetch: Callable = http_fetch) -> list[dict]:
    status, body = fetch(email, key)
    if status == 404:
        return []
    if status == 401:
        raise LookupFailed("invalid HIBP API key")
    if status == 429:
        raise LookupFailed("rate limited by HIBP, try again later")
    if status != 200:
        raise LookupFailed(f"HIBP returned HTTP {status}")
    out = []
    for b in json.loads(body):
        out.append({
            "name": b.get("Name"),
            "date": b.get("BreachDate"),
            "data": b.get("DataClasses", []),
        })
    return sorted(out, key=lambda x: x["date"] or "", reverse=True)


def pause():  # HIBP rate limit friendly pause for batch use
    time.sleep(1.7)
