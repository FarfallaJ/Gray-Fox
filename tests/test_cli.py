import json

from grayfox import cli


class FakeShodan:
    def favicon_search(self, h, page=1):
        return {"matches": [{"ip_str": "1.1.1.1", "hostnames": ["a.tld"], "port": 443}] if page == 1 else []}

    def jarm_search(self, j, page=1):
        return {"matches": []}

    def host(self, ip):
        return {"ip_str": ip, "data": []}


NO_NET = {"shodan": None, "crt_http": None, "dns_http": None, "vt_key": None}


def test_cli_hunt_json(capsys):
    deps = {"shodan": FakeShodan(), "crt_http": None, "dns_http": None, "vt_key": None}
    rc = cli.main(["hunt", "favicon:123", "--format", "json"], deps=deps)
    out = capsys.readouterr().out
    assert rc == 0
    data = json.loads(out)
    assert data["seed"] == "favicon:123"
    assert any(n["indicator"] == "1.1.1.1" for n in data["nodes"])


def test_cli_hunt_dot(capsys):
    deps = {"shodan": FakeShodan(), "crt_http": None, "dns_http": None, "vt_key": None}
    rc = cli.main(["hunt", "favicon:123", "--format", "dot"], deps=deps)
    assert rc == 0
    assert capsys.readouterr().out.startswith("digraph grayfox")


class _Guard:
    def check(self):
        return {"ok": True, "ip": "203.0.113.1", "asn": "AS64511", "tunnel": ["WireGuard Tunnel"]}

    def tunnel(self):
        return {"ok": True}


def _active(missing=()):
    def boom(**kw):
        raise AssertionError("extractors must not be built for a preview")
    return {"guard": _Guard(), "extractors_fn": boom,
            "missing": lambda jarm: list(missing), "limiter": None}


def test_cli_fingerprint_active_is_gated(capsys):
    rc = cli.main(["fingerprint", "bad.tld", "--active"],
                  deps={**NO_NET, "active": _active()})
    out = capsys.readouterr().out
    assert rc == 0
    assert '"gate": "confirm_required"' in out


def test_cli_fingerprint_passive_without_key_errors():
    rc = cli.main(["fingerprint", "1.2.3.4"], deps=dict(NO_NET))
    assert rc == 2


def test_cli_hunt_station_refuses_cdn_edge(capsys):
    def fake_station_enrich(ind):
        if ind == "1.1.1.1":
            return {"verdict": "benign", "risk_score": 1,
                    "hosting": "shared-cdn:Cloudflare", "tags": ["shared-cdn:Cloudflare"]}
        return {}
    deps = {"shodan": FakeShodan(), "crt_http": None, "dns_http": None,
            "vt_key": None, "station_enrich": fake_station_enrich}
    rc = cli.main(["hunt", "favicon:123", "--format", "json", "--station"], deps=deps)
    out = capsys.readouterr().out
    assert rc == 0
    data = json.loads(out)
    edge = [e for e in data["edges"] if e["dst"] == "1.1.1.1"][0]
    assert edge.get("refused") is True and edge["confidence"] == "none"
    assert data["enrichment"]["edges_refused"] == 1


def test_cli_active_refuses_without_opsec_deps(capsys):
    rc = cli.main(["fingerprint", "bad.tld", "--active", "--confirm"],
                  deps={**NO_NET, "active": _active(missing=["curl_cffi"])})
    assert rc == 2
    assert "pip install curl_cffi" in capsys.readouterr().err


def test_cli_active_confirm_refused_by_egress_returns_nonzero(capsys):
    class Home(_Guard):
        def check(self):
            return {"ok": False, "reason": "egress ASN AS64500 is a home ASN"}
    a = _active()
    a["guard"] = Home()
    a["extractors_fn"] = lambda jarm: {"http": lambda h: (_ for _ in ()).throw(AssertionError("probed"))}
    rc = cli.main(["fingerprint", "bad.tld", "--active", "--confirm"],
                  deps={**NO_NET, "active": a})
    out = json.loads(capsys.readouterr().out)
    assert rc == 3
    assert out["gate"] == "egress_refused" and out["probes_sent"] == []
