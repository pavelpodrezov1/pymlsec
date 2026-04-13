from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ..net import CachedSession, NetworkError


@dataclass
class NVDCVE:
    cve_id: str
    description: Optional[str]
    cvss_score: Optional[float]
    cvss_severity: Optional[str]
    cvss_vector: Optional[str]
    references: list[str]


class NVDClient:
    def __init__(self, session: CachedSession, api_key: Optional[str] = None) -> None:
        self.s = session
        self.api_key = api_key
        self.base = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def _headers(self) -> dict[str, str]:
        h: dict[str, str] = {}
        if self.api_key:
            h["apiKey"] = self.api_key
        return h

    def fetch_cve(self, cve_id: str) -> Optional[NVDCVE]:
        params = {"cveId": cve_id}
        try:
            data: Any = self.s.get_json(self.base, params=params, headers=self._headers(), ttl_s=7 * 24 * 3600)
        except NetworkError:
            return None

        vulns = data.get("vulnerabilities") or []
        if not vulns:
            return None

        cve = (vulns[0] or {}).get("cve") or {}
        # description
        desc = None
        for d in cve.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = d.get("value")
                break
        if not desc:
            # fallback: first
            ds = cve.get("descriptions") or []
            if ds:
                desc = ds[0].get("value")

        # references
        refs = []
        for r in cve.get("references") or []:
            u = r.get("url")
            if u:
                refs.append(str(u))

        score, severity, vector = self._extract_cvss(cve.get("metrics") or {})

        return NVDCVE(
            cve_id=cve_id,
            description=str(desc) if desc else None,
            cvss_score=score,
            cvss_severity=severity,
            cvss_vector=vector,
            references=refs,
        )

    def _extract_cvss(self, metrics: dict[str, Any]) -> tuple[Optional[float], Optional[str], Optional[str]]:
        """
        В NVD метрики могут быть cvssMetricV40/cvssMetricV31/cvssMetricV30/cvssMetricV2 и т.д.
        Берём "самую свежую" из доступных.
        """
        for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            arr = metrics.get(key)
            if not arr:
                continue
            m = arr[0] or {}
            cvss = m.get("cvssData") or {}
            score = cvss.get("baseScore")
            vector = cvss.get("vectorString")
            sev = m.get("baseSeverity") or cvss.get("baseSeverity")
            try:
                score_f = float(score) if score is not None else None
            except Exception:
                score_f = None
            return score_f, str(sev).lower() if sev else None, str(vector) if vector else None
        return None, None, None

