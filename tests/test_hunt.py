from grayfox.hunt import hunt


class FakeShodan:
    def __init__(self, favicon_matches=None):
        self._fav = favicon_matches or []

    def favicon_search(self, h, page=1):
        return {"matches": self._fav if page == 1 else []}

    def jarm_search(self, j, page=1):
        return {"matches": []}

    def host(self, ip):
        return {
            "ip_str": ip, "asn": "AS1", "org": "X",
            "data": [{"product": "nginx", "http": {"title": "T", "favicon": {"hash": 555}}}],
        }


def test_hunt_favicon_signature_seed():
    s = FakeShodan(favicon_matches=[{"ip_str": "1.1.1.1", "hostnames": ["a.tld"], "port": 443}])
    c = hunt("favicon:123", shodan=s)
    assert c["seed"] == "favicon:123"
    assert any(n["indicator"] == "1.1.1.1" for n in c["nodes"])
    assert any(e["pivot"] == "favicon" for e in c["edges"])


def test_hunt_domain_seed_cert_and_corroborated_pdns():
    def crt_http(url, params):
        return [{"name_value": "a.evil.tld\nb.evil.tld", "common_name": "evil.tld"}]

    def dns_http(url, headers=None):
        if "virustotal" in url:
            return {"data": [{"attributes": {"ip_address": "9.9.9.9", "host_name": "evil.tld"}}]}
        return {"passive_dns": [{"address": "9.9.9.9", "hostname": "evil.tld"}]}

    c = hunt("evil.tld", crt_http=crt_http, dns_http=dns_http,
             dns_text_http=lambda url: "", vt_key="K")
    inds = {n["indicator"] for n in c["nodes"]}
    assert "a.evil.tld" in inds and "b.evil.tld" in inds  # cert siblings
    assert "9.9.9.9" in inds  # passive DNS, corroborated by vt + otx


def test_hunt_domain_seed_drops_uncorroborated_pdns():
    def crt_http(url, params):
        return []

    def dns_http(url, headers=None):
        if "virustotal" in url:
            return {"data": [{"attributes": {"ip_address": "9.9.9.9", "host_name": "evil.tld"}}]}
        return {"passive_dns": []}  # OTX has nothing -> single source only

    c = hunt("evil.tld", crt_http=crt_http, dns_http=dns_http,
             dns_text_http=lambda url: "", vt_key="K")
    assert "9.9.9.9" not in {n["indicator"] for n in c["nodes"]}


def test_hunt_ip_seed_fingerprints_then_pivots():
    s = FakeShodan(favicon_matches=[{"ip_str": "2.2.2.2", "hostnames": [], "port": 443}])
    c = hunt("1.2.3.4", shodan=s, dns_http=lambda url, headers=None: {},
             dns_text_http=lambda url: "")
    assert any(n["indicator"] == "2.2.2.2" for n in c["nodes"])


def test_hunt_cert_signature_seed():
    def crt_http(url, params):
        return [{"name_value": "sib1.tld\nsib2.tld"}]

    c = hunt("cert:deadbeef", crt_http=crt_http)
    inds = {n["indicator"] for n in c["nodes"]}
    assert {"sib1.tld", "sib2.tld"} <= inds
    assert c["seed"] == "cert:deadbeef"


def test_hunt_domain_seed_runs_ns_pivot():
    c = hunt(
        "target.tld",
        crt_http=lambda url, params: [],
        dns_http=lambda url, headers=None: {},
        dns_text_http=lambda url: "",
        ns_resolver=lambda d: ["ns1.evil-infra.tk"],
        ns_reverse=lambda nsname: ["sibling.tld"],
    )
    assert "sibling.tld" in {n["indicator"] for n in c["nodes"]}


