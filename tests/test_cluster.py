from grayfox import cluster

SEED = {"indicator": "favicon:123", "kind": "favicon"}


def test_build_basic_nodes_and_edges():
    hits = [
        {"indicator": "1.1.1.1", "kind": "ip", "pivot": "favicon",
         "confidence": "high", "hostnames": ["a.evil.tld"], "port": 443},
        {"indicator": "2.2.2.2", "kind": "ip", "pivot": "favicon",
         "confidence": "high", "hostnames": [], "port": 443},
    ]
    c = cluster.build(SEED, hits)
    assert {n["indicator"] for n in c["nodes"]} == {"favicon:123", "1.1.1.1", "2.2.2.2"}
    assert len(c["edges"]) == 2
    assert all(e["src"] == "favicon:123" and e["confidence"] == "high" for e in c["edges"])
    seed_node = next(n for n in c["nodes"] if n["indicator"] == "favicon:123")
    assert seed_node["role"] == "seed"


def test_dedupe_nodes_and_merge_context():
    hits = [
        {"indicator": "1.1.1.1", "kind": "ip", "pivot": "favicon",
         "hostnames": ["a.evil.tld"], "port": 443},
        {"indicator": "1.1.1.1", "kind": "ip", "pivot": "favicon",
         "hostnames": ["b.evil.tld"], "port": 8443},
    ]
    c = cluster.build(SEED, hits)
    node = next(n for n in c["nodes"] if n["indicator"] == "1.1.1.1")
    assert node["hostnames"] == ["a.evil.tld", "b.evil.tld"]
    assert node["ports"] == [443, 8443]
    assert len(c["edges"]) == 1  # same (src, dst, pivot) deduped


def test_edges_distinct_per_pivot():
    hits = [
        {"indicator": "1.1.1.1", "kind": "ip", "pivot": "favicon"},
        {"indicator": "1.1.1.1", "kind": "ip", "pivot": "jarm"},
    ]
    c = cluster.build(SEED, hits)
    assert len(c["edges"]) == 2
    assert {e["pivot"] for e in c["edges"]} == {"favicon", "jarm"}


def test_node_cap_bounds_expansion():
    hits = [{"indicator": f"10.0.0.{i}", "kind": "ip", "pivot": "favicon"} for i in range(10)]
    c = cluster.build(SEED, hits, node_cap=4)  # seed + 3 discovered
    assert len(c["nodes"]) == 4
    assert c["capped"] is True


def test_seed_hit_is_not_self_linked():
    hits = [{"indicator": "favicon:123", "kind": "favicon", "pivot": "favicon"}]
    c = cluster.build(SEED, hits)
    assert len(c["nodes"]) == 1
    assert c["edges"] == []


def test_corroborate_requires_multiple_sources():
    hits = [
        {"indicator": "1.1.1.1", "pivot": "pdns", "source": "vt", "kind": "ip"},
        {"indicator": "1.1.1.1", "pivot": "pdns", "source": "otx", "kind": "ip"},  # corroborated
        {"indicator": "2.2.2.2", "pivot": "pdns", "source": "vt", "kind": "ip"},   # single source
        {"indicator": "3.3.3.3", "pivot": "favicon", "source": "shodan", "kind": "ip"},  # strong
    ]
    kept = cluster.corroborate(hits, min_sources=2)
    assert sorted({h["indicator"] for h in kept}) == ["1.1.1.1", "3.3.3.3"]
