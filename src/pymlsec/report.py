from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .config import severity_rank
from .models import Package
from .licenses import LicenseFinding
from .html_report import render_html


@dataclass
class VulnFinding:
    package: str
    version: Optional[str]
    ids: list[str]
    summary: str
    severity: str
    cvss: Optional[float]
    sources: list[str]
    references: list[str]


@dataclass
class ScanResult:
    packages: list[Package]
    licenses: list[LicenseFinding]
    vulns: list[VulnFinding]
    sbom: Optional[dict[str, Any]] = None
    meta: dict[str, Any] = field(default_factory=dict)


def summarize(result: ScanResult) -> dict[str, Any]:
    max_cvss = None
    max_sev = "unknown"

    for v in result.vulns:
        if v.cvss is not None:
            max_cvss = v.cvss if max_cvss is None else max(max_cvss, v.cvss)
        if severity_rank(v.severity) > severity_rank(max_sev):
            max_sev = v.severity

    lic_unknown = sum(1 for l in result.licenses if l.spdx is None)
    lic_high = sum(1 for l in result.licenses if l.risk == "high")

    return {
        "packages": len(result.packages),
        "vulnerabilities": len(result.vulns),
        "max_severity": max_sev,
        "max_cvss": max_cvss,
        "licenses_unknown": lic_unknown,
        "licenses_high_risk": lic_high,
    }


def to_json_dict(result: ScanResult) -> dict[str, Any]:
    return {
        "tool": {"name": "pymlsec"},
        "summary": summarize(result),
        "meta": result.meta,
        "packages": [
            {
                "name": p.name,
                "version": p.version,
                "summary": p.summary,
            }
            for p in result.packages
        ],
        "licenses": [
            {
                "package": l.package,
                "version": l.version,
                "spdx": l.spdx,
                "risk": l.risk,
                "source": l.source,
                "raw": l.raw,
            }
            for l in result.licenses
        ],
        "vulnerabilities": [
            {
                "package": v.package,
                "version": v.version,
                "ids": v.ids,
                "severity": v.severity,
                "cvss": v.cvss,
                "sources": v.sources,
                "summary": v.summary,
                "references": v.references,
            }
            for v in result.vulns
        ],
        "sbom": result.sbom,
    }


def render_text(result: ScanResult) -> str:
    s = summarize(result)
    lines: list[str] = []

    lines.append("pymlsec report")
    lines.append(f"packages: {s['packages']}")
    lines.append(
        f"vulnerabilities: {s['vulnerabilities']} "
        f"(max_severity={s['max_severity']}, max_cvss={s['max_cvss']})"
    )
    lines.append(
        f"licenses: unknown={s['licenses_unknown']}, high_risk={s['licenses_high_risk']}"
    )

    if result.meta:
        lines.append("")
        lines.append("Runtime info:")
        for key in ("mode", "bdu_status", "bdu_hits", "bdu_error"):
            if key in result.meta:
                lines.append(f"- {key}: {result.meta.get(key)}")

    lines.append("")
    lines.append("Top vulnerabilities:")

    vulns = sorted(
        result.vulns,
        key=lambda v: (
            v.cvss if v.cvss is not None else -1.0,
            severity_rank(v.severity),
        ),
        reverse=True,
    )[:30]

    for v in vulns:
        ids = ",".join(v.ids[:5])
        srcs = ",".join(v.sources)
        lines.append(
            f"- {v.package}=={v.version}: {v.severity} cvss={v.cvss} "
            f"sources=[{srcs}] ids=[{ids}] {v.summary[:120]}"
        )

    lines.append("")
    lines.append("Licenses:")

    for l in sorted(result.licenses, key=lambda x: (x.risk, x.package)):
        lines.append(
            f"- {l.package}=={l.version}: "
            f"spdx={l.spdx} risk={l.risk} source={l.source}"
        )

    return "\n".join(lines)


def write_pdf(html_path: Path, pdf_path: Path) -> None:
    """
    Генерация PDF из HTML через weasyprint
    """
    try:
        from weasyprint import HTML

        HTML(filename=str(html_path)).write_pdf(str(pdf_path))
    except Exception:
        # если не установлен weasyprint — просто пропускаем
        pass


def write_outputs(result: ScanResult, out_dir: str, fmt: str) -> None:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)

    # JSON
    if fmt in ("json", "both"):
        (d / "report.json").write_text(
            json.dumps(to_json_dict(result), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    # TEXT
    if fmt in ("text", "both"):
        (d / "report.txt").write_text(
            render_text(result),
            encoding="utf-8",
        )

    # HTML (всегда генерируем)
    html_path = d / "report.html"
    html_path.write_text(
        render_html(result),
        encoding="utf-8",
    )

    # PDF (если возможно)
    pdf_path = d / "report.pdf"
    if html_path.exists():
        write_pdf(html_path, pdf_path)

    # SBOM
    if result.sbom is not None:
        (d / "sbom.cdx.json").write_text(
            json.dumps(result.sbom, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
