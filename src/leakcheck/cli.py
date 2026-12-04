from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from . import breaches, pwned, strength


def check_password(pw: str, offline: bool = False, fetch=pwned.http_fetch) -> dict:
    s = strength.analyze(pw)
    res = {"strength": s, "pwned_count": None, "verdict": None}
    if not offline:
        res["pwned_count"] = pwned.times_pwned(pw, fetch)
    if res["pwned_count"]:
        res["verdict"] = "COMPROMISED"
    elif s["rating"] == "WEAK":
        res["verdict"] = "WEAK"
    else:
        res["verdict"] = "OK"
    return res


EXIT = {"OK": 0, "WEAK": 1, "COMPROMISED": 2}
ICON = {"OK": "🟢", "WEAK": "🟡", "COMPROMISED": "🔴"}


def cmd_password(a) -> int:
    pw = sys.stdin.readline().rstrip("\n") if a.stdin else getpass.getpass("Hasło (nie będzie widoczne): ")
    if not pw:
        print("Puste hasło.", file=sys.stderr)
        return 3
    try:
        r = check_password(pw, a.offline)
    except pwned.LookupFailed as e:
        print(f"Błąd sieci: {e}", file=sys.stderr)
        return 3
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        n = r["pwned_count"]
        print(f"{ICON[r['verdict']]} {r['verdict']}")
        if n:
            print(f"  - Hasło pojawiło się w wyciekach {n:,} razy. ZMIEŃ je wszędzie, gdzie go używasz.")
        elif n == 0:
            print("  - Nie znaleziono w znanych wyciekach (to nie znaczy, że jest bezpieczne).")
        print(f"  - Siła: {r['strength']['rating']} (~{r['strength']['bits']} bitów)")
        for w in r["strength"]["warnings"]:
            print(f"  - {w}")
    return EXIT[r["verdict"]]


def cmd_email(a) -> int:
    key = os.environ.get("HIBP_API_KEY")
    if not key:
        print("Ustaw HIBP_API_KEY (płatny klucz z haveibeenpwned.com/API/Key).", file=sys.stderr)
        return 3
    try:
        found = breaches.check_email(a.email, key)
    except pwned.LookupFailed as e:
        print(f"Błąd: {e}", file=sys.stderr)
        return 3
    if a.json:
        print(json.dumps(found, ensure_ascii=False, indent=2))
    elif not found:
        print("🟢 Brak wycieków dla tego adresu w bazie HIBP.")
    else:
        print(f"🔴 {len(found)} wyciek(ów):")
        for b in found:
            print(f"  - {b['name']} ({b['date']}): {', '.join(b['data'][:6])}")
        print("Zmień hasła w tych serwisach i włącz 2FA.")
    return 2 if found else 0


def cmd_file(a) -> int:
    """Check many passwords (one per line). Never prints the passwords themselves."""
    worst = 0
    with open(a.path, encoding="utf-8") as f:
        lines = [l.rstrip("\n") for l in f if l.strip()]
    for i, pw in enumerate(lines, 1):
        try:
            r = check_password(pw, a.offline)
        except pwned.LookupFailed as e:
            print(f"#{i}: błąd sieci ({e})", file=sys.stderr)
            return 3
        extra = f", wycieki: {r['pwned_count']:,}" if r["pwned_count"] else ""
        print(f"#{i}: {ICON[r['verdict']]} {r['verdict']}{extra}")
        worst = max(worst, EXIT[r["verdict"]])
    return worst


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="leakcheck", description="Sprawdź, czy Twoje hasła/maile wyciekły.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("password", help="sprawdź jedno hasło (wpisywane ukryte)")
    sp.add_argument("--stdin", action="store_true", help="czytaj hasło ze stdin")
    sp.add_argument("--offline", action="store_true", help="tylko siła, bez sieci")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_password)
    se = sub.add_parser("email", help="sprawdź wycieki adresu (wymaga HIBP_API_KEY)")
    se.add_argument("email")
    se.add_argument("--json", action="store_true")
    se.set_defaults(fn=cmd_email)
    sf = sub.add_parser("file", help="sprawdź hasła z pliku (jedno na linię)")
    sf.add_argument("path")
    sf.add_argument("--offline", action="store_true")
    sf.set_defaults(fn=cmd_file)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
