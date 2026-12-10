import base64
import hashlib

import mmh3
import pytest

from grayfox import fingerprint as fp


# -- seed parsing ---------------------------------------------------------
def test_parse_seed_url():
    s = fp.parse_seed("https://bad.example.com/login?x=1")
    assert s["kind"] == "url" and s["host"] == "bad.example.com"


def test_parse_seed_ip():
    s = fp.parse_seed("185.100.87.202")
    assert s["kind"] == "ip" and s["host"] == "185.100.87.202"


def test_parse_seed_domain_with_port():
    s = fp.parse_seed("login-verify.tk:8443")
    assert s["kind"] == "domain" and s["host"] == "login-verify.tk"


# -- favicon convention ---------------------------------------------------
def test_favicon_hash_uses_shodan_base64_convention():
    data = b"A" * 200  # long enough that base64 line breaks matter
    out = fp.favicon_hash(data)
    assert out["mmh3"] == mmh3.hash(base64.encodebytes(data))
    # Must NOT be the plain-b64 (no line breaks) value — that is the common bug.
    assert out["mmh3"] != mmh3.hash(base64.b64encode(data))
    assert out["sha256"] == hashlib.sha256(data).hexdigest()


# -- the gate -------------------------------------------------------------
class OkGuard:
    def check(self):
        return {"ok": True, "ip": "203.0.113.1", "asn": "AS64511", "org": "vpn", "tunnel": ["WireGuard Tunnel"]}

    def tunnel(self):
        return {"ok": True, "interfaces": ["WireGuard Tunnel"]}


def test_active_without_confirm_is_gated():
    calls = []
    ex = {"http": lambda h: calls.append(h)}
    out = fp.fingerprint("bad.example.com", active=True, confirm=False,
                         extractors=ex, guard=OkGuard())
    assert out["gate"] == "confirm_required"
    assert out["host"] == "bad.example.com"
    assert out["egress"]["ok"] is True and out["egress"]["asn"] == "AS64511"
    assert "favicon" not in out  # nothing was computed
    assert calls == []


def test_active_fires_only_with_confirm():
    data = b"X" * 120
    extractors = {
        "favicon": lambda host: data,
        "http": lambda host: {"server": "nginx", "title": "Login", "body_sha256": "deadbeef"},
        "jarm": lambda host: "jarmhash",
    }
    out = fp.fingerprint("bad.example.com", active=True, confirm=True,
                         extractors=extractors, jarm=True, guard=OkGuard())
    assert out["source"] == "active"
    assert out["favicon"]["mmh3"] == mmh3.hash(base64.encodebytes(data))
    assert out["http"]["server"] == "nginx"
    assert out["jarm"] == "jarmhash"


# -- passive mapping ------------------------------------------------------
def test_passive_maps_shodan_record():
    rec = {
        "ip_str": "185.100.87.202",
        "asn": "AS1234",
        "org": "EvilCorp",
        "data": [
            {
                "product": "nginx",
                "ssl": {
                    "jarm": "jarm123",
                    "cert": {
                        "fingerprint": {"sha256": "deadbeef"},
                        "serial": 42,
                        "issuer": {"CN": "Let's Encrypt"},
                        "subject": {"CN": "bad.example.com"},
                    },
                },
                "http": {
                    "title": "Portal",
                    "html": "<html>hi</html>",
                    "favicon": {"hash": 987654},
                },
            }
        ],
    }

    class FakeShodan:
        def host(self, ip):
            return rec

    out = fp.fingerprint("185.100.87.202", shodan=FakeShodan())
    assert out["source"] == "passive:shodan"
    assert out["ips"] == ["185.100.87.202"]
    assert out["asn"]["org"] == "EvilCorp"
    assert out["tls"]["sha256"] == "deadbeef"
    assert out["tls"]["serial"] == "42"
    assert out["jarm"] == "jarm123"
    assert out["favicon"]["mmh3"] == 987654
    assert out["http"]["title"] == "Portal"


def test_passive_without_shodan_errors():
    with pytest.raises(ValueError):
        fp.fingerprint("185.100.87.202")


def test_passive_domain_not_yet_supported():
    class FakeShodan:
        def host(self, ip):
            return {}

    with pytest.raises(NotImplementedError):
        fp.fingerprint("bad.example.com", shodan=FakeShodan())
