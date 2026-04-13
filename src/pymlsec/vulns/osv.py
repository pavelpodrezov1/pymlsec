from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ..deps import Package
from ..net import CachedSession, NetworkError
from ..purl import purl_pypi


@dataclass
class OSVVuln:
    osv_id: str
    summary: Optional[str]
    details: Optional[str]
    aliases: list[str]
    references: list[str]


class OSVClient:
    def __init__(self, session: CachedSession) -> None:
        self.s = session
        self.base = "https://api.osv.dev/v1"

    def query_batch(self, packages: list[Package]) -> dict[str, list[str]]:
        """
        Возвращает mapping package canonical_name -> list[osv_id]
        """
        queries = []
        idx_to_pkg = []
        for p in packages:
            if not p.version:
                continue
            queries.append({"package": {"purl": purl_pypi(p.name, p.version)}})
            idx_to_pkg.append(p)

        if not queries:
            return {}

        payload = {"queries": queries}
        data = self.s.post_json(f"{self.base}/querybatch", payload, ttl_s=12 * 3600)

        results = data.get("results") or []
        mapping: dict[str, list[str]] = {}
        for i, res in enumerate(results):
            if i >= len(idx_to_pkg):
                break
            pkg = idx_to_pkg[i]
            vulns = res.get("vulns") or []
            ids = [v.get("id") for v in vulns if v.get("id")]
            mapping[pkg.canonical_name] = [str(x) for x in ids]
        return mapping

    def get_vuln(self, osv_id: str) -> Optional[OSVVuln]:
        try:
            data: Any = self.s.get_json(f"{self.base}/vulns/{osv_id}", ttl_s=7 * 24 * 3600)
        except NetworkError:
            return None

        aliases = list(data.get("aliases") or [])
        # references: list of dicts {type,url}
        refs = []
        for r in data.get("references") or []:
            u = r.get("url")
            if u:
                refs.append(str(u))

        return OSVVuln(
            osv_id=osv_id,
            summary=data.get("summary"),
            details=data.get("details"),
            aliases=[str(a) for a in aliases],
            references=refs,
        )

