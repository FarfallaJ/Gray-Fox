import io

from grayfox import banner


def test_banner_has_wordmark():
    art = banner.banner()
    assert "G R A Y   F O X" in art


def test_print_banner_writes_to_stream():
    buf = io.StringIO()
    banner.print_banner(stream=buf)
    assert "GRAY" in buf.getvalue().replace(" ", "")


def test_no_banner_env_suppresses(monkeypatch):
    monkeypatch.setenv("GRAYFOX_NO_BANNER", "1")
    buf = io.StringIO()
    banner.print_banner(stream=buf)
    assert buf.getvalue() == ""
