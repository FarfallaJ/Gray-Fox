"""A thin Shodan client with a per-hunt query-credit cap.

Shodan's free tier meters query credits, so every call that spends one goes through
``_spend()``, which stops the hunt before it blows the budget. ``host()`` is a
*passive* read of Shodan's existing scan of an IP — it never contacts the target.

The HTTP layer is injectable (``http=...``) so the client is fully testable offline.
"""
from __future__ import annotations

from typing import Any, Callable
from urllib.parse import quote

SHODAN_BASE = "https://api.shodan.io"

HttpFn = Callable[[str, dict[str, Any]], dict[str, Any]]


class ShodanError(RuntimeError):
    """A Shodan request failed."""


class CreditCapExceeded(RuntimeError):
    """The per-hunt Shodan query cap was reached."""


class ShodanClient:
    def __init__(
        self,
        api_key: str,
        http: HttpFn | None = None,
        query_cap: int = 50,
        base: str = SHODAN_BASE,
    ) -> None:
        if not api_key:
            raise ShodanError("a Shodan API key is required")
        self.api_key = api_key
        self._http = http or self._default_http
        self.query_cap = query_cap
        self.base = base.rstrip("/")
        self.queries_used = 0

    # -- HTTP -------------------------------------------------------------
    def _default_http(self, url: str, params: dict[str, Any]) -> dict[str, Any]:
        import requests

        try:
            resp = requests.get(url, params=params, timeout=20)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:  # pragma: no cover - network
            # The key rides in the query string, so scrub it from the error and drop
            # the chained cause (whose message also carries the URL) before surfacing.
            raise ShodanError(str(exc).replace(self.api_key, "***")) from None

    def _spend(self) -> None:
        if self.queries_used >= self.query_cap:
            raise CreditCapExceeded(
                f"Shodan query cap reached ({self.query_cap}); stopping the hunt"
            )
        self.queries_used += 1

    # -- Reads ------------------------------------------------------------
    def host(self, ip: str) -> dict[str, Any]:
        """Passive read of Shodan's existing scan of an IP. No contact with the target."""
        self._spend()
        return self._http(
            f"{self.base}/shodan/host/{quote(str(ip), safe='')}", {"key": self.api_key}
        )

    def search(self, query: str, page: int = 1) -> dict[str, Any]:
        self._spend()
        return self._http(
            f"{self.base}/shodan/host/search",
            {"key": self.api_key, "query": query, "page": page},
        )

    def count(self, query: str) -> dict[str, Any]:
        """How many hosts match a query. Shodan does not charge credits for this."""
        return self._http(
            f"{self.base}/shodan/host/count",
            {"key": self.api_key, "query": query},
        )

    # -- Pivot helpers ----------------------------------------------------
    def favicon_search(self, mmh3_hash: int, page: int = 1) -> dict[str, Any]:
        return self.search(f"http.favicon.hash:{mmh3_hash}", page=page)

    def jarm_search(self, jarm: str, page: int = 1) -> dict[str, Any]:
        return self.search(f"ssl.jarm:{jarm}", page=page)
