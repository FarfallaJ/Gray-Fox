import pytest

from grayfox.shodan_client import ShodanClient, CreditCapExceeded, ShodanError


def make_client(**kw):
    calls = []

    def fake_http(url, params):
        calls.append((url, params))
        return {"ok": True, "url": url}

    return ShodanClient("KEY", http=fake_http, **kw), calls


def test_requires_key():
    with pytest.raises(ShodanError):
        ShodanClient("")


def test_host_calls_right_url():
    c, calls = make_client()
    c.host("1.2.3.4")
    assert calls[0][0].endswith("/shodan/host/1.2.3.4")
    assert calls[0][1]["key"] == "KEY"


def test_favicon_search_builds_query():
    c, calls = make_client()
    c.favicon_search(-1278323681)
    assert calls[0][0].endswith("/shodan/host/search")
    assert calls[0][1]["query"] == "http.favicon.hash:-1278323681"


def test_jarm_search_builds_query():
    c, calls = make_client()
    c.jarm_search("2ad2ad0002ad2ad22c42d42d0000")
    assert calls[0][1]["query"] == "ssl.jarm:2ad2ad0002ad2ad22c42d42d0000"


def test_credit_cap_stops_the_hunt():
    c, _ = make_client(query_cap=2)
    c.host("1.1.1.1")
    c.search("x")
    with pytest.raises(CreditCapExceeded):
        c.search("y")
    assert c.queries_used == 2


def test_count_does_not_spend_credits():
    c, _ = make_client(query_cap=1)
    c.count("port:443")
    c.count("port:80")
    assert c.queries_used == 0


def test_error_redacts_the_api_key(monkeypatch):
    import requests

    def boom(url, params=None, timeout=None):
        # Mimic requests surfacing the full URL (with the key) in its message.
        raise requests.RequestException(f"500 Server Error for url: {url}?key={params['key']}")

    monkeypatch.setattr(requests, "get", boom)
    c = ShodanClient("SUPERSECRETKEY")  # default (real) transport
    with pytest.raises(ShodanError) as ei:
        c.host("1.2.3.4")
    msg = str(ei.value)
    assert "SUPERSECRETKEY" not in msg
    assert "***" in msg
