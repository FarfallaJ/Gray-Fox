from grayfox import pivots
from grayfox.pivots import common, favicon, jarm
from grayfox.shodan_client import CreditCapExceeded


class FakeShodan:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def favicon_search(self, h, page=1):
        self.calls.append(("favicon", h, page))
        i = page - 1
        return {"matches": self.pages[i] if i < len(self.pages) else []}

    def jarm_search(self, j, page=1):
        self.calls.append(("jarm", j, page))
        i = page - 1
        return {"matches": self.pages[i] if i < len(self.pages) else []}


def M(ip, hostnames=None, port=443):
    return {"ip_str": ip, "hostnames": hostnames or [], "port": port}


def test_favicon_pivot_extracts_hits():
    s = FakeShodan([[M("1.1.1.1", ["a.tld"]), M("2.2.2.2")]])
    hits = favicon.favicon_pivot(s, 16009104)
    assert [h["indicator"] for h in hits] == ["1.1.1.1", "2.2.2.2"]
    assert hits[0]["pivot"] == "favicon" and hits[0]["confidence"] == "high"
    assert hits[0]["hostnames"] == ["a.tld"]
    assert s.calls[0] == ("favicon", 16009104, 1)


def test_jarm_pivot():
    s = FakeShodan([[M("3.3.3.3")]])
    hits = jarm.jarm_pivot(s, "abc")
    assert hits[0]["indicator"] == "3.3.3.3" and hits[0]["pivot"] == "jarm"


def test_match_without_ip_is_skipped():
    hits = common.hits_from_matches([{"hostnames": ["x"]}, M("9.9.9.9")], pivot="favicon")
    assert [h["indicator"] for h in hits] == ["9.9.9.9"]


def test_paged_search_stops_on_short_page():
    calls = []

    def sf(page):
        calls.append(page)
        return {"matches": [{"ip_str": "1.1.1.1"}]}  # 1 < page_size

    got = common.paged_search(sf, max_results=100, page_size=100)
    assert len(got) == 1 and calls == [1]


def test_paged_search_pages_until_max_results():
    def sf(page):
        return {"matches": [{"ip_str": f"1.1.{page}.0"}, {"ip_str": f"1.1.{page}.1"}]}

    got = common.paged_search(sf, max_results=3, page_size=2)
    assert len(got) == 3  # 2 from page 1 + 1 trimmed from page 2


def test_paged_search_stops_on_credit_cap():
    def sf(page):
        if page == 1:
            return {"matches": [{"ip_str": "1.1.1.1"}, {"ip_str": "1.1.1.2"}]}
        raise CreditCapExceeded("cap")

    got = common.paged_search(sf, max_results=100, page_size=2)
    assert len(got) == 2


def test_run_pivots_combines_favicon_and_jarm():
    s = FakeShodan([[M("1.1.1.1")]])
    hits = pivots.run_pivots(s, {"favicon": 123, "jarm": "xyz"})
    assert len(hits) == 2
    assert {h["pivot"] for h in hits} == {"favicon", "jarm"}


def test_signatures_from_bundle():
    bundle = {"favicon": {"mmh3": 42}, "jarm": "jx"}
    assert pivots.signatures_from_bundle(bundle) == {"favicon": 42, "jarm": "jx"}


def test_signatures_from_seed():
    assert pivots.signatures_from_seed({"kind": "favicon", "value": 7}) == {"favicon": 7}
    assert pivots.signatures_from_seed({"kind": "jarm", "value": "j"}) == {"jarm": "j"}
    assert pivots.signatures_from_seed({"kind": "ip", "value": "1.1.1.1"}) == {}
