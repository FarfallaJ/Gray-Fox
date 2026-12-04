from grayfox import config


def test_env_var_wins(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "from-environ")
    assert config.get("SHODAN_API_KEY") == "from-environ"


def test_grayfox_env_file(tmp_path, monkeypatch):
    envf = tmp_path / "gf.env"
    envf.write_text("SHODAN_API_KEY=abc123\n# a comment\nVT_API_KEY='quoted'\n")
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setenv("GRAYFOX_ENV", str(envf))
    assert config.get("SHODAN_API_KEY") == "abc123"
    assert config.get("VT_API_KEY") == "quoted"


def test_station_env_fallback(tmp_path, monkeypatch):
    station = tmp_path / "station.env"
    station.write_text("OTX_API_KEY=otx-shared\n")
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.delenv("GRAYFOX_ENV", raising=False)
    monkeypatch.setenv("IOC_ENRICH_ENV", str(station))
    assert config.get("OTX_API_KEY") == "otx-shared"


def test_grayfox_env_overrides_station(tmp_path, monkeypatch):
    gf = tmp_path / "gf.env"
    gf.write_text("SHODAN_API_KEY=from-grayfox\n")
    st = tmp_path / "st.env"
    st.write_text("SHODAN_API_KEY=from-station\n")
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.setenv("GRAYFOX_ENV", str(gf))
    monkeypatch.setenv("IOC_ENRICH_ENV", str(st))
    assert config.get("SHODAN_API_KEY") == "from-grayfox"


def test_export_prefix_and_default(tmp_path, monkeypatch):
    envf = tmp_path / "gf.env"
    envf.write_text("export SHODAN_API_KEY=xyz\n")
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.setenv("GRAYFOX_ENV", str(envf))
    assert config.get("SHODAN_API_KEY") == "xyz"
    assert config.get("NOPE_API_KEY", "fallback") == "fallback"


def test_key_status_names_only(tmp_path, monkeypatch):
    gf = tmp_path / "gf.env"
    gf.write_text("SHODAN_API_KEY=present\n")
    monkeypatch.setenv("GRAYFOX_ENV", str(gf))
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.delenv("GREYNOISE_API_KEY", raising=False)
    monkeypatch.delenv("IOC_ENRICH_ENV", raising=False)
    status = config.key_status()
    assert status["SHODAN_API_KEY"] is True
    assert status["VT_API_KEY"] is False
