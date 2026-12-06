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


def test_cert_falls_back_to_certspotter_when_crtsh_fails():
    from grayfox.pivots.cert import cert_pivot

    def crtsh_http(url, params):
        raise RuntimeError("crt.sh timed out")

    def cs_http(url, params):
        assert "certspotter" in url
        return [{"dns_names": ["a.evil.tld", "*.evil.tld"]}]

    hits = cert_pivot("evil.tld", http=crtsh_http, cs_http=cs_http)
    inds = {h["indicator"] for h in hits}
    assert "a.evil.tld" in inds and "evil.tld" in inds
    assert all(h["pivot"] == "cert" for h in hits)


def test_cert_returns_empty_when_both_ct_sources_fail():
    from grayfox.pivots.cert import cert_pivot

    def boom(url, params):
        raise RuntimeError("down")

    assert cert_pivot("evil.tld", http=boom, cs_http=boom) == []


def test_hunt_is_resilient_to_a_raising_pivot():
    # A pivot that raises must be recorded and skipped, not abort the hunt.
    from grayfox import hunt as hunt_mod

    def boom_reverse(ns):
        raise RuntimeError("ns source 500")

    r = hunt_mod.hunt("evil.tld", crt_http=lambda u, p: [],
                      ns_resolver=lambda d: ["ns1.shady.tld"],
                      ns_reverse=boom_reverse,
                      dns_http=lambda u, headers=None: {},
                      dns_text_http=lambda u: "")
    assert r["seed"] == "evil.tld"              # returned, did not raise
    assert any(s["pivot"] == "ns" for s in r.get("skipped_pivots", []))
