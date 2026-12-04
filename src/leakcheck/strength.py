"""Offline password strength heuristics (no network, no logging)."""
from __future__ import annotations

import math
import re
import string

COMMON = {
    "password", "qwerty", "123456", "123456789", "12345678", "111111", "abc123",
    "iloveyou", "admin", "welcome", "letmein", "monkey", "dragon", "haslo",
    "hasło", "polska", "qwertyuiop", "zaq12wsx", "1q2w3e4r", "football",
}
WALKS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321", "abcdefghij"]


def charset_size(pw: str) -> int:
    n = 0
    if re.search(r"[a-z]", pw): n += 26
    if re.search(r"[A-Z]", pw): n += 26
    if re.search(r"\d", pw): n += 10
    if re.search(r"[%s]" % re.escape(string.punctuation), pw): n += 32
    if re.search(r"[^\x00-\x7f]", pw): n += 30
    return n or 1


def analyze(pw: str) -> dict:
    warnings: list[str] = []
    low = pw.lower()
    bits = len(pw) * math.log2(charset_size(pw))

    if len(pw) < 12:
        warnings.append("krótsze niż 12 znaków")
    if low in COMMON or any(c in low for c in COMMON if len(c) >= 6):
        warnings.append("zawiera bardzo popularne hasło")
        bits = min(bits, 20)
    if re.fullmatch(r"(.)\1+", pw):
        warnings.append("jeden powtarzany znak")
        bits = min(bits, 10)
    if re.search(r"(.{1,3})\1{2,}", pw):
        warnings.append("powtarzający się wzorzec")
        bits *= 0.6
    for w in WALKS:
        if any(w[i:i + 4] in low or w[i:i + 4][::-1] in low for i in range(len(w) - 3)):
            warnings.append("ciąg z klawiatury/alfabetu/cyfr")
            bits *= 0.7
            break
    if re.search(r"(19|20)\d{2}\b", pw):
        warnings.append("zawiera rok")
        bits *= 0.85
    if pw.isalpha() or pw.isdigit():
        warnings.append("tylko litery albo tylko cyfry")

    bits = round(bits)
    rating = "WEAK" if bits < 40 else "OK" if bits < 70 else "STRONG"
    return {"bits": bits, "rating": rating, "warnings": warnings}
