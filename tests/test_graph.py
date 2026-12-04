import pytest

from grayfox import graph

CLUSTER = {
    "seed": "favicon:123",
    "nodes": [
        {"indicator": "favicon:123", "kind": "favicon", "role": "seed"},
        {"indicator": "1.1.1.1", "kind": "ip", "hostnames": ["a.evil.tld"]},
        {"indicator": "2.2.2.2", "kind": "ip", "verdict": "malicious"},
    ],
    "edges": [
        {"src": "favicon:123", "dst": "1.1.1.1", "pivot": "favicon", "confidence": "high"},
        {"src": "favicon:123", "dst": "2.2.2.2", "pivot": "favicon", "confidence": "high"},
    ],
}


def test_to_dot():
    d = graph.to_dot(CLUSTER)
    assert d.startswith("digraph grayfox")
    assert "(seed)" in d
    assert '-> "1.1.1.1"' in d
    assert "#f4c7c3" in d  # malicious fill


def test_to_mermaid():
    m = graph.to_mermaid(CLUSTER)
    assert m.startswith("graph LR")
    assert "-->|favicon|" in m
    assert "classDef malicious" in m


def test_to_csv():
    lines = graph.to_csv(CLUSTER).splitlines()
    assert lines[0] == "src,dst,pivot,confidence"
    assert len(lines) == 3


def test_to_maltego():
    c = graph.to_maltego_csv(CLUSTER)
    assert c.splitlines()[0] == "src,src_type,dst,dst_type,pivot,confidence"
    assert "ip" in c


def test_render_dispatch_and_unknown():
    assert graph.render(CLUSTER, "json").startswith("{")
    with pytest.raises(ValueError):
        graph.render(CLUSTER, "bogus")
