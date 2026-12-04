from grayfox.pivots import cert


def fake_http(entries):
    def _h(url, params):
        assert "crt.sh" in url
        assert params["output"] == "json"
        return entries

    return _h


def test_cert_pivot_extracts_sibling_domains():
    entries = [
        {"name_value": "a.evil.tld\n*.evil.tld", "common_name": "evil.tld"},
        {"name_value": "b.evil.tld", "common_name": "b.evil.tld"},
    ]
    hits = cert.cert_pivot("evil.tld", http=fake_http(entries), exclude="evil.tld")
    inds = sorted(h["indicator"] for h in hits)
    assert inds == ["a.evil.tld", "b.evil.tld"]  # wildcard stripped, seed excluded
    assert all(
        h["pivot"] == "cert" and h["kind"] == "domain" and h["confidence"] == "high"
        for h in hits
    )


def test_cert_pivot_empty():
    hits = cert.cert_pivot("nothing.tld", http=lambda u, p: [])
    assert hits == []
