from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .config import LicensePolicy
from .pypi import PyPIClient
from .spdx import SPDXData, fetch_spdx_license_ids, is_known_spdx_id
from .deps import Package


# очень упрощённая классификация "риска" (эвристика, настраивается политикой)
STRONG_COPYLEFT = {
    "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0-only", "GPL-3.0-or-later",
    "AGPL-3.0-only", "AGPL-3.0-or-later",
}
WEAK_COPYLEFT = {"LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MPL-2.0", "CDDL-1.0"}
PERMISSIVE = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "CC0-1.0"}


@dataclass
class LicenseFinding:
    package: str
    version: Optional[str]
    raw: Optional[str]
    spdx: Optional[str]
    source: str  # metadata|pypi|unknown
    risk: str    # low|medium|high|unknown


def _risk_of(spdx: Optional[str]) -> str:
    if not spdx:
        return "unknown"
    if spdx in STRONG_COPYLEFT:
        return "high"
    if spdx in WEAK_COPYLEFT:
        return "medium"
    if spdx in PERMISSIVE:
        return "low"
    return "unknown"


def normalize_to_spdx(raw: str) -> Optional[str]:
    """
    Грубая эвристика нормализации «как написали лицензию» -> SPDX id.
    Для диплома это ок как прототип; дальше можно расширять маппинги и выражения.
    """
    s = raw.strip()
    if not s:
        return None

    low = s.lower()

    # явные SPDX-like значения
    if re.fullmatch(r"[A-Za-z0-9\.\-+]+", s) and any(x in s for x in ["MIT", "Apache", "GPL", "LGPL", "AGPL", "BSD", "MPL", "CDDL"]):
        # не гарантируем, что это валидный SPDX, просто оставим как кандидат
        return s

    if "mit" in low:
        return "MIT"
    if "apache" in low and "2" in low:
        return "Apache-2.0"
    if "bsd" in low and "3" in low:
        return "BSD-3-Clause"
    if "bsd" in low and "2" in low:
        return "BSD-2-Clause"
    if low.strip() in {"isc", "isc license"}:
        return "ISC"

    # GPL family
    if "agpl" in low:
        if "or later" in low or "+" in low:
            return "AGPL-3.0-or-later"
        return "AGPL-3.0-only"
    if "lgpl" in low:
        if "2.1" in low:
            return "LGPL-2.1-only"
        if "3" in low:
            return "LGPL-3.0-only"
        return "LGPL-3.0-only"
    if "gpl" in low:
        if "2" in low:
            return "GPL-2.0-only"
        if "3" in low:
            return "GPL-3.0-only"
        return "GPL-3.0-only"

    if "mpl" in low and ("2" in low or "2.0" in low):
        return "MPL-2.0"
    if "cddl" in low and ("1" in low or "1.0" in low):
        return "CDDL-1.0"

    return None


def audit_licenses(packages: list[Package], pypi: PyPIClient, spdx_data: SPDXData, use_pypi: bool) -> list[LicenseFinding]:
    findings: list[LicenseFinding] = []

    for pkg in packages:
        raw = pkg.license_declared
        spdx = normalize_to_spdx(raw) if raw else None
        src = "metadata" if raw else "unknown"

        if (not spdx or spdx == "UNKNOWN") and use_pypi:
            meta = pypi.get_project(pkg.name)
            if meta:
                # 1) пытаемся info.license
                if meta.license:
                    spdx2 = normalize_to_spdx(meta.license)
                    if spdx2:
                        spdx = spdx2
                        raw = meta.license
                        src = "pypi"
                # 2) если всё ещё нет — ищем по classifiers
                if not spdx and meta.classifiers:
                    for c in meta.classifiers:
                        cl = c.lower()
                        if cl.startswith("license ::"):
                            spdx2 = normalize_to_spdx(c)
                            if spdx2:
                                spdx = spdx2
                                raw = c
                                src = "pypi"
                                break

        # валидация по SPDX списку (если spdx найден)
        if spdx and not is_known_spdx_id(spdx, spdx_data):
            # неизвестный идентификатор — считаем как unknown (чтобы не давать ложной уверенности)
            spdx = None

        findings.append(
            LicenseFinding(
                package=pkg.name,
                version=pkg.version,
                raw=raw,
                spdx=spdx,
                source=src if spdx else "unknown",
                risk=_risk_of(spdx),
            )
        )

    return findings


def check_license_policy(findings: list[LicenseFinding], policy: LicensePolicy) -> list[str]:
    """
    Возвращает список нарушений политики лицензирования.
    """
    violations: list[str] = []
    for f in findings:
        if f.spdx is None:
            if policy.fail_on_unknown:
                violations.append(f"{f.package}=={f.version}: license unknown")
            continue

        if policy.allow and f.spdx not in policy.allow:
            violations.append(f"{f.package}=={f.version}: {f.spdx} not in allow-list")
        if f.spdx in policy.deny:
            violations.append(f"{f.package}=={f.version}: {f.spdx} is denied")
    return violations

