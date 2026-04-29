"""DefectDojo API v2 client.

Wraps the endpoints needed for product reporting: products, engagements,
tests, test_types, findings, risk_acceptance, sla_configurations,
test_imports, endpoint_status, notes, jira_finding_mappings, users.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterator, TypeVar
from urllib.parse import urljoin

import requests

T = TypeVar("T")


class DefectDojoError(Exception):
    pass


class DefectDojoClient:
    def __init__(self, base_url: str, token: str, timeout: int = 30, max_workers: int = 10):
        if not base_url or not token:
            raise DefectDojoError("DD_URL and DD_API_TOKEN are required")
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout
        self.max_workers = max_workers
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Token {token}",
                "Accept": "application/json",
                "User-Agent": "dd-report/1.0",
            }
        )
        self._test_type_cache: dict[int, str] = {}
        self._user_cache: dict[int, dict] = {}

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict:
        url = urljoin(self.base_url, path.lstrip("/"))
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                resp = self.session.get(url, params=params, timeout=self.timeout)
                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", "5"))
                    time.sleep(min(retry_after, 30))
                    continue
                if resp.status_code >= 500:
                    raise DefectDojoError(f"server {resp.status_code} from {url}")
                if resp.status_code == 404:
                    raise DefectDojoError(f"not found: {url}")
                if resp.status_code == 401:
                    raise DefectDojoError("unauthorized — check DD_API_TOKEN")
                resp.raise_for_status()
                return resp.json()
            except (requests.RequestException, DefectDojoError) as e:
                last_exc = e
                if attempt < 2 and (
                    isinstance(e, requests.RequestException)
                    or "server 5" in str(e)
                ):
                    time.sleep(2 ** attempt)
                    continue
                raise
        assert last_exc
        raise last_exc

    def _paginate(self, path: str, params: dict[str, Any] | None = None) -> Iterator[dict]:
        params = dict(params or {})
        params.setdefault("limit", 100)
        params.setdefault("offset", 0)
        while True:
            page = self._get(path, params=params)
            for item in page.get("results", []):
                yield item
            if not page.get("next"):
                return
            params["offset"] += params["limit"]

    def map_concurrent(
        self,
        fn: Callable[[T], Any],
        items: list[T],
    ) -> list:
        """Run fn over items with bounded concurrency. Order preserved."""
        if not items:
            return []
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            return list(pool.map(fn, items))

    # ---- core endpoints ----

    def get_product(self, product_id: int) -> dict:
        return self._get(f"api/v2/products/{product_id}/")

    def list_active_engagements(self, product_id: int) -> list[dict]:
        return list(
            self._paginate(
                "api/v2/engagements/",
                params={"product": product_id, "active": "true"},
            )
        )

    def list_tests(self, engagement_id: int) -> list[dict]:
        return list(
            self._paginate(
                "api/v2/tests/",
                params={"engagement": engagement_id},
            )
        )

    def list_active_findings(self, test_id: int) -> list[dict]:
        return list(
            self._paginate(
                "api/v2/findings/",
                params={"test": test_id, "active": "true"},
            )
        )

    def get_test_type_name(self, test_type_id: int) -> str:
        if test_type_id in self._test_type_cache:
            return self._test_type_cache[test_type_id]
        try:
            data = self._get(f"api/v2/test_types/{test_type_id}/")
            name = data.get("name", f"Test Type {test_type_id}")
        except DefectDojoError:
            name = f"Test Type {test_type_id}"
        self._test_type_cache[test_type_id] = name
        return name

    # ---- Phase 2 endpoints ----

    def list_risk_acceptance(self, product_id: int) -> list[dict]:
        """Risk acceptance records for a product. Includes accepted_findings list."""
        return list(
            self._paginate(
                "api/v2/risk_acceptance/",
                params={"engagement__product": product_id},
            )
        )

    def list_sla_configurations(self) -> list[dict]:
        return list(self._paginate("api/v2/sla_configurations/"))

    def list_test_imports(self, test_id: int) -> list[dict]:
        return list(
            self._paginate(
                "api/v2/test_imports/",
                params={"test": test_id},
            )
        )

    def list_endpoint_status_for_finding(self, finding_id: int) -> list[dict]:
        return list(
            self._paginate(
                "api/v2/endpoint_status/",
                params={"finding": finding_id},
            )
        )

    def list_notes_for_finding(self, finding_id: int) -> list[dict]:
        try:
            data = self._get(f"api/v2/findings/{finding_id}/notes/")
        except DefectDojoError:
            return []
        if isinstance(data, list):
            return data
        return data.get("results") or []

    def list_jira_mappings(self, finding_id: int) -> list[dict]:
        return list(
            self._paginate(
                "api/v2/jira_finding_mappings/",
                params={"finding": finding_id},
            )
        )

    def get_user(self, user_id: int) -> dict:
        if user_id in self._user_cache:
            return self._user_cache[user_id]
        try:
            data = self._get(f"api/v2/users/{user_id}/")
        except DefectDojoError:
            data = {"id": user_id, "username": f"user-{user_id}"}
        self._user_cache[user_id] = data
        return data

    def list_endpoints(self, ids: list[int]) -> dict[int, dict]:
        """Resolve a batch of endpoint IDs to host/path strings."""
        if not ids:
            return {}
        results = self.map_concurrent(self._safe_get_endpoint, list(set(ids)))
        return {ep["id"]: ep for ep in results if ep}

    def _safe_get_endpoint(self, endpoint_id: int) -> dict | None:
        try:
            return self._get(f"api/v2/endpoints/{endpoint_id}/")
        except DefectDojoError:
            return None
