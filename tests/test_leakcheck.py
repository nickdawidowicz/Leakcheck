from leakcheck import breaches, strength
from leakcheck.cli import check_password
from leakcheck.pwned import parse_range, sha1_upper, times_pwned

# SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
FAKE = "0000000000000000000000000000000000A:0\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:10000\r\nFFFF:2"


def fake_fetch(prefix):
    assert len(prefix) == 5 and prefix == "5BAA6"  # only 5 chars leave the machine
    return FAKE


def test_sha1():
    assert sha1_upper("password").startswith("5BAA61E4")


def test_found():
    assert times_pwned("password", fake_fetch) == 10000


def test_padding_ignored():
    assert parse_range("ABC:0", "ABC") == 0


def test_not_found():
    assert parse_range(FAKE, "DEADBEEF") == 0


def test_verdict_compromised():
    assert check_password("password", fetch=fake_fetch)["verdict"] == "COMPROMISED"


def test_strength_weak_and_strong():
    assert strength.analyze("123456")["rating"] == "WEAK"
    assert strength.analyze("k9#Vx!2pLq@7Zr&4Wm")["rating"] == "STRONG"


def test_email_404_and_parse():
    assert breaches.check_email("a@b.c", "k", lambda e, k: (404, "")) == []
    body = '[{"Name":"X","BreachDate":"2020-01-01","DataClasses":["Passwords"]}]'
    assert breaches.check_email("a@b.c", "k", lambda e, k: (200, body))[0]["name"] == "X"
