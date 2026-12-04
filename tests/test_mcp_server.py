"""Gray Fox MCP server pure-logic tests (no MCP runtime, no network)."""
from grayfox import mcp_server


def test_status_reports_keys_and_station(monkeypatch):
    out = mcp_server._status()
    assert "keys" in out and isinstance(out["keys"], dict)
    assert "station_bridge_available" in out
    assert "version" in out


def test_fingerprint_without_key_errors(monkeypatch):
    monkeypatch.setattr(mcp_server.config, "shodan_key", lambda: None)
    out = mcp_server._fingerprint("example.com", active=False)
    assert "error" in out and "Shodan" in out["error"]


def test_chain_runs_hooks_in_order():
    calls = []
    f = mcp_server._chain([
        lambda c: (calls.append("a"), c)[1],
        lambda c: (calls.append("b"), c)[1],
    ])
    f({"nodes": [], "edges": []})
    assert calls == ["a", "b"]


def test_build_server_or_skip():
    # build_server needs the mcp package; just assert it doesn't crash at import
    # and that the builder is callable.
    assert callable(mcp_server.build_server)
