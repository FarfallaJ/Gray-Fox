import pytest

from grayfox import seed


def test_favicon_signature_seed():
    s = seed.parse("favicon:-1278323681")
    assert s["kind"] == "favicon"
    assert s["value"] == -1278323681
    assert s["host"] is None
    assert s["indicator"] == "favicon:-1278323681"
    assert seed.is_signature(s)


def test_jarm_signature_seed():
    s = seed.parse("jarm:2ad2ad0002ad2ad22c42d42d0000")
    assert s["kind"] == "jarm"
    assert s["value"] == "2ad2ad0002ad2ad22c42d42d0000"
    assert seed.is_signature(s)


def test_cert_signature_seed():
    s = seed.parse("cert:deadbeefcafe")
    assert s["kind"] == "cert"
    assert s["indicator"] == "cert:deadbeefcafe"


def test_domain_prefix_seed():
    s = seed.parse("domain:bad.example.com")
    assert s["kind"] == "domain" and s["host"] == "bad.example.com"
    assert not seed.is_signature(s)


def test_ip_prefix_seed():
    s = seed.parse("ip:185.100.87.202")
    assert s["kind"] == "ip" and s["host"] == "185.100.87.202"


def test_url_prefix_seed():
    s = seed.parse("url:bad.example.com/login")
    assert s["kind"] == "url" and s["host"] == "bad.example.com"


def test_bare_url_seed():
    s = seed.parse("https://bad.example.com/x")
    assert s["kind"] == "url" and s["host"] == "bad.example.com"


def test_bare_host_with_port():
    s = seed.parse("login-verify.tk:8443")
    assert s["kind"] == "domain" and s["host"] == "login-verify.tk"


def test_bare_ip():
    s = seed.parse("1.2.3.4")
    assert s["kind"] == "ip" and s["indicator"] == "1.2.3.4"


def test_favicon_seed_must_be_int():
    with pytest.raises(ValueError):
        seed.parse("favicon:not-a-number")
