from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ..deps import Package
from ..net import CachedSession, NetworkError


@dataclass
class GitHubAdvisory:
    ghsa_id: str
    cve_id: Optional[str]
    severity: str
    summary: str
    cvss_score: Optional[float]
    references: list[str]


class GitHubAdvisoryClient:
    def __init__(self, session: CachedSession, token: Optional[str] = None) -> None:
        self.s = session
        self.token = token
        self.base = "https://api.github.com"

    def _headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
        }
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def query_by_affects(self, packages: list[Package], chunk_size: int = 50) -> list[GitHubAdvisory]:
        """
        Используем /advisories?ecosystem=pip&affects=pkg@ver,pkg2@ver2

        chunk_size нужен, чтобы не раздувать URL.
        """
        result: list[GitHubAdvisory] = []

        items = []
        for p in packages:
            if p.version:
                items.append(f"{p.name}@{p.version}")

        if not items:
            return []

        for i in range(0, len(items), chunk_size):
            chunk = items[i:i + chunk_size]
            params = {
                "ecosystem": "pip",
                "affects": ",".join(chunk),
                "per_page": 100,
                "direction": "desc",
                "sort": "published",
            }
            try:
                data: Any = self.s.get_json(f"{self.base}/advisories", params=params, headers=self._headers(), ttl_s=12 * 3600)
            except NetworkError:
                continue

            # data is a list of advisories
            if not isinstance(data, list):
                continue

            for a in data:
                ghsa = a.get("ghsa_id")
                if not ghsa:
                    continue
                cve = a.get("cve_id") or None
                severity = (a.get("severity") or "unknown").lower()
                summary = a.get("summary") or ""
                cvss = a.get("cvss") or {}
                score = cvss.get("score")
                try:
                    score_f = float(score) if score is not None else None
                except Exception:
                    score_f = None

                refs = []
                for r in a.get("references") or []:
                    if r:
                        refs.append(str(r))

                result.append(
                    GitHubAdvisory(
                        ghsa_id=str(ghsa),
                        cve_id=str(cve) if cve else None,
                        severity=severity,
                        summary=str(summary),
                        cvss_score=score_f,
                        references=refs,
                    )
                )

        return result

