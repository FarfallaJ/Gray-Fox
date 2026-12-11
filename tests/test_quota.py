"""Per-source quota: tiered enrichment, GreyNoise node cap, VT/OTX gating, MCP
quota block. No network — every lookup is faked."""
from types import SimpleNamespace

import pytest

from grayfox import greynoise, mcp_server
from grayfox.enrich import station_bridge
from grayfox.hunt import hunt

Q = pytest.importorskip("ioc_enrich.quota")

RISK = {"seed.tld": 50, "1.1.1.1": 10, "2.2.2.2": 90, "3.3.3.3": 60, "4.4.4.4": 20}


def _cluster():
    nodes = [{"indicator": "seed.tld", "kind": "domain", "role": "seed"}]
    nodes += [{"indicator": ip, "kind": "ip"} for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4")]
    edges = [{"src": "seed.tld", "dst": n["indicator"], "pivot": "favicon",
              "confidence": "medium"} for n in nodes[1:]]
    return {"seed": "seed.tld", "nodes": nodes, "edges": edges}


def _tiered(calls):
    def fn(ind, sources=None, prior=None, ledger=None):
        calls.append((ind, tuple(sources or ()), bool(prior)))
        srcs = list(prior or []) + [SimpleNamespace(source=s) for s in sources or ()]
        skipped = []
        if ledger is not None:
            skipped = [s for s in sources or () if not ledger.allow(s)]
        d = {"verdict": "suspicious" if RISK[ind] >= 35 else "benign",
             "risk_score": RISK[ind], "tags": [], "hosting": "",
             "skipped_sources": skipped}
        if "greynoise" in (sources or ()) and "greynoise" not in skipped:
            d["sources"] = [{"source": "greynoise", "verdict": "benign",
                             "raw": {"noise": ind == "2.2.2.2", "riot": False,
                                     "classification": "benign"}}]
        return SimpleNamespace(sources=srcs, to_dict=lambda d=d: d)
    return fn


def test_tiered_scarce_sources_only_on_seed_and_top_nodes(monkeypatch):
    monkeypatch.delenv("STATION_SCARCE_SOURCES", raising=False)
    calls = []
    hook = station_bridge(tiered_fn=_tiered(calls), cdn_fn=lambda *t: None,
                          budget=10, scarce_top=1)
    c = hook(_cluster())
    cheap = [x for x in calls if "abusech" in x[1]]
    scarce = [x for x in calls if "greynoise" in x[1]]
    assert len(cheap) == 5 and not any("virustotal" in x[1] for x in cheap)
    assert [x[0] for x in scarce] == ["seed.tld", "2.2.2.2"]   # seed + highest risk
    assert all(x[2] for x in scarce)                            # merged with cheap tier
    tiers = c["enrichment"]["tiers"]
    assert tiers["mode"] == "tiered" and tiers["scarce_nodes"] == ["seed.tld", "2.2.2.2"]
    n2 = next(n for n in c["nodes"] if n["indicator"] == "2.2.2.2")
    assert n2["greynoise"]["noise"] is True and n2["noise"] is True


def test_full_enrichment_on_request():
    calls = []
    station_bridge(tiered_fn=_tiered(calls), cdn_fn=lambda *t: None, full=True)(_cluster())
    assert len(calls) == 5 and all(x[1] == () for x in calls)  # all sources, one pass


def test_bridge_reports_ledger_skips():
    calls = []
    led = Q.QuotaLedger({"virustotal": 1, "greynoise": 1})
    c = station_bridge(tiered_fn=_tiered(calls), cdn_fn=lambda *t: None,
                       ledger=led, scarce_top=2)(_cluster())
    skipped = {x["source"]: x["nodes"] for x in c["enrichment"]["skipped_sources"]}
    assert skipped == {"virustotal": 2, "greynoise": 2}
    assert led.used("greynoise") == 1


def test_greynoise_node_limit_and_ledger():
    looked = []

    def http(url, headers=None):
        looked.append(url.rsplit("/", 1)[1])
        return {"classification": "benign"}
    c = _cluster()
    for n in c["nodes"]:
        n["risk_score"] = RISK[n["indicator"]]
    greynoise.annotate_cluster(c, key="K", http=http, limit=2)
    assert looked == ["2.2.2.2", "3.3.3.3"]  # highest risk first
    assert c["greynoise_check"] == {"checked": 2, "not_checked": 2,
                                    "reason": "per-hunt GreyNoise node limit (2)"}

    looked.clear()
    led = Q.QuotaLedger({"greynoise": 1})
    c = _cluster()
    c["nodes"][1]["greynoise"] = {"noise": False}   # already classified by Station
    greynoise.annotate_cluster(c, key="K", http=http, limit=None, ledger=led)
    assert looked == ["2.2.2.2"]
    assert c["greynoise_check"]["not_checked"] == 2
    assert led.skipped_sources()[0]["source"] == "greynoise"


def test_hunt_ledger_gates_passive_dns_keys():
    seen = []

    def dns_http(url, headers=None):
        seen.append(url)
        return {}
    led = Q.QuotaLedger({"virustotal": 0, "otx": 5})
    hunt("evil.tld", crt_http=lambda url, params: [{"name_value": "a.evil.tld"}],
         dns_http=dns_http, dns_text_http=lambda url: "",
         vt_key="V", otx_key="O", ledger=led)
    assert not any("virustotal" in u for u in seen)
    assert led.used("otx") == 1 and led.skipped_sources()[0]["source"] == "virustotal"


def test_mcp_hunt_reports_quota(monkeypatch):
    shodan = SimpleNamespace(queries_used=2, query_cap=50)
    monkeypatch.setattr(mcp_server, "_deps", lambda: {
        "shodan": shodan, "vt_key": None, "otx_key": None, "validin_key": None,
        "ht_key": None, "gn_key": "K", "ns_reverse": None})
    monkeypatch.setattr(mcp_server, "_hunt_fn", lambda seed, **k: k["enrich"](_cluster()))
    monkeypatch.setattr(mcp_server.greynoise, "classify",
                        lambda ip, key=None, http=None: {"classification": "benign"})
    monkeypatch.setattr(mcp_server.config, "greynoise_node_limit", lambda: 3)
    out = mcp_server._hunt("seed.tld")
    q = out["quota"]
    assert q["line"].startswith("shodan-query 2/50 · greynoise 3/")
    assert q["skipped_sources"] == [{"source": "greynoise", "skipped_lookups": 1,
                                     "reason": "per-hunt GreyNoise node limit (3)"}]
    md = mcp_server._hunt("seed.tld", format="mermaid")
    assert "quota" in md
