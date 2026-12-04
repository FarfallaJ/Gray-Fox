from grayfox import greynoise


def test_classify():
    def http(url, headers=None):
        assert url.endswith("/1.2.3.4")
        return {"noise": True, "riot": False, "classification": "malicious", "name": "Mirai"}

    info = greynoise.classify("1.2.3.4", key="K", http=http)
    assert info["noise"] is True
    assert info["classification"] == "malicious"


def test_annotate_cluster_flags_noise():
    cluster = {
        "nodes": [
            {"indicator": "favicon:1", "kind": "favicon", "role": "seed"},
            {"indicator": "1.1.1.1", "kind": "ip"},
            {"indicator": "2.2.2.2", "kind": "ip"},
            {"indicator": "x.tld", "kind": "domain"},
        ],
        "edges": [],
    }

    def http(url, headers=None):
        if url.endswith("1.1.1.1"):
            return {"noise": True, "riot": False, "classification": "benign", "name": "Censys"}
        if url.endswith("2.2.2.2"):
            return {"noise": False, "riot": False, "classification": "malicious", "name": "Bad"}
        return {}

    greynoise.annotate_cluster(cluster, key="K", http=http)
    n1 = next(n for n in cluster["nodes"] if n["indicator"] == "1.1.1.1")
    n2 = next(n for n in cluster["nodes"] if n["indicator"] == "2.2.2.2")
    assert n1.get("noise") is True  # background scanner -> pruneable
    assert not n2.get("noise")      # malicious but not noise -> kept
    assert n2["greynoise"]["classification"] == "malicious"
    seed = next(n for n in cluster["nodes"] if n.get("role") == "seed")
    assert "greynoise" not in seed  # seed untouched


def test_drop_noise():
    cluster = {
        "seed": "s",
        "nodes": [
            {"indicator": "s", "role": "seed", "kind": "favicon"},
            {"indicator": "1.1.1.1", "kind": "ip", "noise": True},
            {"indicator": "2.2.2.2", "kind": "ip"},
        ],
        "edges": [
            {"src": "s", "dst": "1.1.1.1", "pivot": "favicon"},
            {"src": "s", "dst": "2.2.2.2", "pivot": "favicon"},
        ],
    }
    out = greynoise.drop_noise(cluster)
    inds = {n["indicator"] for n in out["nodes"]}
    assert "1.1.1.1" not in inds and "2.2.2.2" in inds
    assert all(e["dst"] != "1.1.1.1" for e in out["edges"])
