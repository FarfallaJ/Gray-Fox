from grayfox.pivots import ns


def test_is_shared_provider():
    assert ns.is_shared_provider("ns1.cloudflare.com")
    assert ns.is_shared_provider("NS-123.AWSDNS-45.org")
    assert ns.is_shared_provider("ns1.domaincontrol.com")  # GoDaddy
    assert not ns.is_shared_provider("ns1.evil-infra.tk")


def test_ns_pivot_skips_shared_and_pivots_rare():
    def resolver(d):
        return ["ns1.cloudflare.com", "ns1.evil-infra.tk", "ns2.evil-infra.tk"]

    reverse_map = {
        "ns1.evil-infra.tk": ["a.evil.tld", "b.evil.tld", "target.tld"],
        "ns2.evil-infra.tk": ["b.evil.tld", "c.evil.tld"],
    }

    hits = ns.ns_pivot("target.tld", resolver=resolver, reverse=lambda n: reverse_map.get(n, []))
    inds = {h["indicator"] for h in hits}
    assert inds == {"a.evil.tld", "b.evil.tld", "c.evil.tld"}  # cloudflare skipped, seed out, deduped
    assert all(h["pivot"] == "ns" and h["confidence"] == "low" for h in hits)
    assert all(h.get("shared_host_candidate") for h in hits)


def test_ns_pivot_without_reverse_is_empty():
    assert ns.ns_pivot("x.tld", resolver=lambda d: ["ns1.evil.tk"], reverse=None) == []


def test_ns_pivot_respects_limit():
    reverse = lambda n: ["a.tld", "b.tld", "c.tld", "d.tld"]
    hits = ns.ns_pivot("s.tld", resolver=lambda d: ["ns1.evil.tk"], reverse=reverse, limit=2)
    assert len(hits) == 2


def test_mnemonic_reverse_parses_ns_records():
    def http(url, headers=None):
        assert "ns1.evil.tk" in url
        return {"data": [
            {"query": "a.tld", "answer": "ns1.evil.tk", "rrtype": "NS"},
            {"query": "b.tld", "answer": "ns1.evil.tk", "rrtype": "NS"},
            {"query": "c.tld", "answer": "other.ns", "rrtype": "NS"},   # different NS -> ignore
            {"query": "a.tld", "answer": "1.2.3.4", "rrtype": "A"},      # not NS -> ignore
        ]}

    rev = ns.mnemonic_reverse(http=http)
    assert rev("ns1.evil.tk") == ["a.tld", "b.tld"]
