"""Station enrichment bridge: verdict annotation + shared-CDN pivot refusal.
No network — enrich_fn and cdn_fn are injected."""
from grayfox.enrich import station_bridge


FAKE = {
    "1.1.1.1": {"verdict": "benign", "risk_score": 1,
                "hosting": "shared-cdn:Cloudflare", "tags": ["shared-cdn:Cloudflare"]},
    "9.9.9.9": {"verdict": "malicious", "risk_score": 80, "hosting": "", "tags": []},
    "evil.tld": {"verdict": "suspicious", "risk_score": 40, "hosting": "", "tags": []},
}


def fake_enrich(ind):
    return FAKE.get(ind, {})


def _cluster():
    return {
        "seed": "seed.tld",
        "nodes": [
            {"indicator": "seed.tld", "kind": "domain", "role": "seed"},
            {"indicator": "1.1.1.1", "kind": "ip"},
            {"indicator": "9.9.9.9", "kind": "ip"},
            {"indicator": "evil.tld", "kind": "domain"},
        ],
        "edges": [
            {"src": "seed.tld", "dst": "1.1.1.1", "pivot": "favicon", "confidence": "medium"},
            {"src": "seed.tld", "dst": "9.9.9.9", "pivot": "jarm", "confidence": "medium"},
            {"src": "seed.tld", "dst": "evil.tld", "pivot": "cert", "confidence": "high"},
        ],
    }


def test_verdicts_annotated_and_cdn_edge_refused():
    hook = station_bridge(enrich_fn=fake_enrich, cdn_fn=lambda *t: None)
    c = hook(_cluster())
    nodes = {n["indicator"]: n for n in c["nodes"]}
    assert nodes["1.1.1.1"]["shared_infra"] is True
    assert nodes["1.1.1.1"]["cdn"] == "Cloudflare"
    assert nodes["1.1.1.1"]["attributable"] is False
    assert nodes["9.9.9.9"]["verdict"] == "malicious" and "shared_infra" not in nodes["9.9.9.9"]
    assert nodes["evil.tld"]["verdict"] == "suspicious"
    edges = {e["dst"]: e for e in c["edges"]}
    assert edges["1.1.1.1"]["confidence"] == "none" and edges["1.1.1.1"]["refused"] is True
    assert edges["9.9.9.9"].get("refused") is None
    assert c["enrichment"]["edges_refused"] == 1 and c["enrichment"]["shared_infra_nodes"] == 1
    assert c["enrichment"]["station_available"] is True


def test_drop_refused_removes_cdn_node_and_edge():
    hook = station_bridge(enrich_fn=fake_enrich, cdn_fn=lambda *t: None, drop_refused=True)
    c = hook(_cluster())
    dsts = {e["dst"] for e in c["edges"]}
    assert "1.1.1.1" not in dsts
    assert "1.1.1.1" not in {n["indicator"] for n in c["nodes"]}
    assert "9.9.9.9" in {n["indicator"] for n in c["nodes"]}


def test_cheap_cdn_detection_without_station(monkeypatch):
    # Simulate Station not installed: _load_station yields no enrich fn. A
    # hostname that screams CDN must still get the node flagged and the edge
    # refused, with no network enrichment.
    def cdn(*texts):
        return "Cloudflare" if any("cloudflare" in (t or "").lower() for t in texts) else None
    monkeypatch.setattr("grayfox.enrich._load_station", lambda: (None, cdn, None))
    c = {
        "seed": "seed.tld",
        "nodes": [
            {"indicator": "seed.tld", "kind": "domain", "role": "seed"},
            {"indicator": "2.2.2.2", "kind": "ip", "hostnames": ["edge.cloudflare.com"]},
        ],
        "edges": [{"src": "seed.tld", "dst": "2.2.2.2", "pivot": "favicon", "confidence": "medium"}],
    }
    out = station_bridge(cdn_fn=cdn)(c)   # enrich_fn defaults -> _load_station -> None
    n = [x for x in out["nodes"] if x["indicator"] == "2.2.2.2"][0]
    assert n["shared_infra"] and n["cdn"] == "Cloudflare"
    assert out["edges"][0]["refused"] is True
    assert out["enrichment"]["station_available"] is False
    assert out["enrichment"]["enriched"] == 0


def test_enrich_budget_capped():
    hook = station_bridge(enrich_fn=fake_enrich, cdn_fn=lambda *t: None, budget=2)
    c = hook(_cluster())
    assert c["enrichment"]["enriched"] == 2   # only 2 of 3 enrichable nodes touched


def test_hosting_classification_three_ways():
    # CDN -> refuse; bulletproof -> keep & flag; shared-hosting benign -> lead;
    # shared-hosting malicious co-tenant -> promoted (kept).
    FAKE = {
        "1.1.1.1": {"verdict": "benign", "hosting": "shared-cdn:Cloudflare",
                    "tags": ["shared-cdn:Cloudflare"]},
        "2.2.2.2": {"verdict": "unknown", "hosting": "bulletproof:DDoS-Guard",
                    "tags": ["bulletproof:DDoS-Guard"]},
        "3.3.3.3": {"verdict": "benign", "hosting": "shared-hosting:Trellian (parking)",
                    "tags": ["shared-hosting:Trellian (parking)"]},
        "evil-cotenant.tld": {"verdict": "malicious",
                              "hosting": "shared-hosting:Trellian (parking)", "tags": []},
    }

    def enr(ind):
        return FAKE.get(ind, {})

    c = {"seed": "s.tld", "nodes": [
        {"indicator": "s.tld", "kind": "domain", "role": "seed"},
        {"indicator": "1.1.1.1", "kind": "ip"},
        {"indicator": "2.2.2.2", "kind": "ip"},
        {"indicator": "3.3.3.3", "kind": "ip"},
        {"indicator": "evil-cotenant.tld", "kind": "domain"}],
        "edges": [
        {"src": "s.tld", "dst": "1.1.1.1", "pivot": "favicon", "confidence": "medium"},
        {"src": "s.tld", "dst": "2.2.2.2", "pivot": "jarm", "confidence": "medium"},
        {"src": "s.tld", "dst": "3.3.3.3", "pivot": "pdns", "confidence": "medium"},
        {"src": "s.tld", "dst": "evil-cotenant.tld", "pivot": "pdns", "confidence": "medium"}]}

    out = station_bridge(enrich_fn=enr, cdn_fn=lambda *t: None, budget=10)(c)
    e = {x["dst"]: x for x in out["edges"]}
    assert e["1.1.1.1"].get("refused") is True                       # CDN refused
    assert e["2.2.2.2"].get("refused") is None                       # bulletproof kept
    assert e["2.2.2.2"]["hosting"].startswith("bulletproof:")
    assert e["3.3.3.3"]["confidence"] == "low" and e["3.3.3.3"]["shared_host_candidate"] is True
    assert e["evil-cotenant.tld"].get("shared_host_candidate") is None   # promoted (kept)
    en = out["enrichment"]
    assert en["edges_refused"] == 1 and en["bulletproof_edges"] == 1
    assert en["shared_host_leads"] == 1 and en["shared_host_promoted"] == 1
