from grayfox.pivots import pdns


def make_json(mapping):
    def _h(url, headers=None):
        for frag, resp in mapping.items():
            if frag in url:
                return resp
        return {}

    return _h


def make_text(mapping):
    def _t(url):
        for frag, resp in mapping.items():
            if frag in url:
                return resp
        return ""

    return _t


def test_domain_seed_all_sources():
    json_http = make_json({
        "/domains/evil.tld/resolutions": {
            "data": [{"attributes": {"ip_address": "1.1.1.1", "host_name": "evil.tld"}}]},
        "/indicators/domain/evil.tld/passive_dns": {
            "passive_dns": [{"address": "2.2.2.2", "hostname": "evil.tld"}]},
        "api.mnemonic.no/pdns/v3/evil.tld": {
            "data": [{"query": "evil.tld", "answer": "3.3.3.3", "rrtype": "A"}]},
    })
    text_http = make_text({"hostsearch/?q=evil.tld": "www.evil.tld,4.4.4.4\nmail.evil.tld,5.5.5.5"})
    hits = pdns.passive_dns_pivot("evil.tld", "domain", vt_key="K",
                                  http=json_http, text_http=text_http)
    assert {h["source"] for h in hits} == {"vt", "otx", "mnemonic", "hackertarget"}
    assert {"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"} <= {h["indicator"] for h in hits}
    assert all(h["kind"] == "ip" and h["confidence"] == "low" for h in hits)


def test_ip_seed_discovers_domains():
    json_http = make_json({
        "/ip_addresses/9.9.9.9/resolutions": {
            "data": [{"attributes": {"ip_address": "9.9.9.9", "host_name": "c.tld"}}]},
        "/indicators/IPv4/9.9.9.9/passive_dns": {"passive_dns": []},
        "api.mnemonic.no/pdns/v3/9.9.9.9": {
            "data": [{"query": "d.tld", "answer": "9.9.9.9", "rrtype": "A"}]},
    })
    text_http = make_text({"reverseiplookup/?q=9.9.9.9": "a.tld\nb.tld"})
    hits = pdns.passive_dns_pivot("9.9.9.9", "ip", vt_key="K",
                                  http=json_http, text_http=text_http)
    assert {"a.tld", "b.tld", "c.tld", "d.tld"} <= {h["indicator"] for h in hits}
    assert all(h["kind"] == "domain" for h in hits)


def test_validin_runs_only_with_key():
    json_http = make_json({
        "/axon/domain/dns/history/evil.tld": {
            "records": [{"type": "A", "value": "7.7.7.7", "key": "evil.tld"}]},
    })
    hits = pdns.passive_dns_pivot("evil.tld", "domain", validin_key="V",
                                  http=json_http, text_http=make_text({}))
    assert any(h["source"] == "validin" and h["indicator"] == "7.7.7.7" for h in hits)


def test_keyless_sources_run_without_keys():
    json_http = make_json({
        "api.mnemonic.no/pdns/v3/evil.tld": {
            "data": [{"query": "evil.tld", "answer": "8.8.8.8", "rrtype": "A"}]},
    })
    hits = pdns.passive_dns_pivot("evil.tld", "domain",
                                  http=json_http, text_http=make_text({}))
    sources = {h["source"] for h in hits}
    assert "mnemonic" in sources
    assert "vt" not in sources and "validin" not in sources


def test_one_source_failure_degrades():
    def json_http(url, headers=None):
        if "virustotal" in url:
            raise RuntimeError("VT down")
        if "mnemonic" in url:
            return {"data": [{"query": "evil.tld", "answer": "8.8.8.8", "rrtype": "A"}]}
        return {}

    hits = pdns.passive_dns_pivot("evil.tld", "domain", vt_key="K",
                                  http=json_http, text_http=make_text({}))
    assert "mnemonic" in {h["source"] for h in hits}


def test_indicator_is_url_encoded():
    # Indicators are hostile input (domains/IPs we hunt). URL metacharacters must be
    # encoded, never interpolated raw into a request path or query.
    urls = []

    def json_http(url, headers=None):
        urls.append(url)
        return {}

    def text_http(url):
        urls.append(url)
        return ""

    pdns.passive_dns_pivot("evil.com/../x?a=b", "domain", vt_key="K", validin_key="V",
                           http=json_http, text_http=text_http)
    assert urls  # sources were actually hit
    for u in urls:
        assert "/../" not in u
        assert "?a=b" not in u


def test_hackertarget_skips_quota_message():
    text_http = make_text({"reverseiplookup/?q=1.2.3.4": "API count exceeded - Increase Quota with Membership"})
    hits = pdns.passive_dns_pivot("1.2.3.4", "ip", http=make_json({}), text_http=text_http)
    assert all(h["source"] != "hackertarget" for h in hits)


def _capture_otx_headers(**kw):
    seen = {}

    def http(url, headers=None):
        if "otx.alienvault.com" in url:
            seen["headers"] = headers
        return {}

    pdns.passive_dns_pivot("evil.tld", "domain", http=http,
                           text_http=lambda url: "", **kw)
    return seen


def test_otx_sends_key_header_when_configured():
    seen = _capture_otx_headers(otx_key="OTXKEY")
    assert seen["headers"] == {"X-OTX-API-KEY": "OTXKEY"}


def test_otx_runs_keyless_without_key():
    seen = _capture_otx_headers()
    assert "headers" in seen  # OTX still queried
    assert not seen["headers"]  # but no key header sent
