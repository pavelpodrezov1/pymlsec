from __future__ import annotations

from .cache import CachePaths, cache_root
from .config import ScanConfig, severity_rank
from .deps import (
    Package,
    collect_installed_packages,
    packages_from_pyproject,
    packages_from_requirements,
    parse_requirements_file,
)
from .licenses import audit_licenses, check_license_policy
from .net import CachedSession
from .pypi import PyPIClient
from .report import ScanResult, VulnFinding
from .sbom import build_cyclonedx_sbom
from .spdx import fetch_spdx_license_ids
from .vulns.osv import OSVClient, OSVVuln
from .vulns.github import GitHubAdvisoryClient
from .vulns.nvd import NVDClient
from .vulns.bdu import BDUClient


def _detect_mode(cfg: ScanConfig) -> str:
    if cfg.mode != "auto":
        return cfg.mode

    from pathlib import Path

    p = Path(cfg.target)
    if p.is_dir():
        if (p / "pyproject.toml").exists():
            return "pyproject"
        if (p / "requirements.txt").exists():
            return "requirements"
    return "env"


def _collect_packages(cfg: ScanConfig) -> list[Package]:
    from pathlib import Path

    mode = _detect_mode(cfg)

    if mode == "env":
        return collect_installed_packages(cfg.python_exe)

    if mode == "pyproject":
        p = Path(cfg.target)
        if p.is_dir():
            return packages_from_pyproject(p / "pyproject.toml")
        return packages_from_pyproject(Path(cfg.target))

    if mode == "requirements":
        p = Path(cfg.target)
        if p.is_dir():
            req_path = p / "requirements.txt"
        else:
            req_path = p
        return packages_from_requirements(req_path)

    return collect_installed_packages(cfg.python_exe)


def _merge_vulns_for_package(
    pkg: Package,
    osv_vulns: list[OSVVuln],
    gh_vulns,
    nvd_map,
    bdu_map,
) -> list[VulnFinding]:
    findings: list[VulnFinding] = []

    gh_by_id = {}
    for g in gh_vulns:
        gh_by_id[g.ghsa_id] = g
        if g.cve_id:
            gh_by_id[g.cve_id] = g

    for ov in osv_vulns:
        ids = {ov.osv_id, *ov.aliases}
        sources = {"OSV"}

        gh = None
        for i in list(ids):
            if i in gh_by_id:
                gh = gh_by_id[i]
                sources.add("GHA")
                ids.add(gh.ghsa_id)
                if gh.cve_id:
                    ids.add(gh.cve_id)
                break

        cvss = None
        sev = "unknown"
        refs = list(ov.references)

        cve_ids = [i for i in ids if i.startswith("CVE-")]
        if cve_ids:
            cve = cve_ids[0]
            n = nvd_map.get(cve)
            if n:
                sources.add("NVD")
                if n.cvss_score is not None:
                    cvss = n.cvss_score
                if n.cvss_severity:
                    sev = n.cvss_severity
                refs.extend(n.references)

            bdu_ids = bdu_map.get(cve) or []
            if bdu_ids:
                sources.add("BDU")
                for b in bdu_ids:
                    ids.add(f"BDU:{b}")

        if sev == "unknown" and gh:
            sev = gh.severity

        if cvss is None and gh and gh.cvss_score is not None:
            cvss = gh.cvss_score

        summary = ov.summary or (gh.summary if gh else "") or ov.osv_id

        findings.append(
            VulnFinding(
                package=pkg.name,
                version=pkg.version,
                ids=sorted(ids),
                summary=summary,
                severity=(sev or "unknown").lower(),
                cvss=cvss,
                sources=sorted(sources),
                references=sorted(set(refs)),
            )
        )

    return findings

def _deduplicate_findings(findings: list[VulnFinding]) -> list[VulnFinding]:
    """
    Объединяет записи об одной и той же уязвимости,
    полученные из разных источников.

    Две записи считаются одинаковой уязвимостью, если:
    - относятся к одному пакету и версии;
    - имеют хотя бы один общий идентификатор
      (CVE, GHSA, OSV/PYSEC, BDU).
    """
    merged: list[VulnFinding] = []

    for finding in findings:
        current = finding
        remaining: list[VulnFinding] = []

        for existing in merged:
            same_package = (
                existing.package.lower() == current.package.lower()
                and existing.version == current.version
            )

            same_vulnerability = bool(
                set(existing.ids) & set(current.ids)
            )

            if same_package and same_vulnerability:
                ids = sorted(set(existing.ids) | set(current.ids))
                sources = sorted(
                    set(existing.sources) | set(current.sources)
                )
                references = sorted(
                    set(existing.references) | set(current.references)
                )

                if existing.cvss is None:
                    cvss = current.cvss
                elif current.cvss is None:
                    cvss = existing.cvss
                else:
                    cvss = max(existing.cvss, current.cvss)

                if severity_rank(current.severity) > severity_rank(existing.severity):
                    severity = current.severity
                else:
                    severity = existing.severity

                # Оставляем наиболее информативное описание.
                summaries = [
                    s
                    for s in (existing.summary, current.summary)
                    if s
                ]
                summary = max(summaries, key=len) if summaries else ""

                current = VulnFinding(
                    package=current.package,
                    version=current.version,
                    ids=ids,
                    summary=summary,
                    severity=severity,
                    cvss=cvss,
                    sources=sources,
                    references=references,
                )
            else:
                remaining.append(existing)

        remaining.append(current)
        merged = remaining

    return merged

def run_scan(cfg: ScanConfig) -> tuple[ScanResult, int]:
    cache = CachePaths(cache_root())
    session = CachedSession(cache=cache, offline=cfg.offline)

    packages = _collect_packages(cfg)

    pypi = PyPIClient(session)
    spdx_data = fetch_spdx_license_ids(session)

    licenses = audit_licenses(packages, pypi, spdx_data, use_pypi=cfg.use_pypi_fallback)

    osv = OSVClient(session)
    gh = GitHubAdvisoryClient(session, token=cfg.github_token)
    nvd = NVDClient(session, api_key=cfg.nvd_api_key)
    bdu = BDUClient(session, cache=cache)

    meta: dict[str, object] = {
        "mode": _detect_mode(cfg),
        "bdu_status": "not_used",
        "bdu_error": None,
        "bdu_hits": 0,
        "sources_enabled": ["OSV", "GHA", "NVD", "BDU"],
    }

    osv_map = osv.query_batch(packages)

    all_osv_ids = set()
    for ids in osv_map.values():
        for i in ids:
            all_osv_ids.add(i)

    osv_details = {}
    for oid in sorted(all_osv_ids):
        v = osv.get_vuln(oid)
        if v:
            osv_details[oid] = v

    gh_advisories = gh.query_by_affects(packages)

    all_cves = set()
    for v in osv_details.values():
        for a in v.aliases:
            if a.startswith("CVE-"):
                all_cves.add(a)
    for g in gh_advisories:
        if g.cve_id:
            all_cves.add(g.cve_id)

    nvd_map = {}
    for cve in sorted(all_cves):
        n = nvd.fetch_cve(cve)
        if n:
            nvd_map[cve] = n

    bdu_map = {}
    try:
        idx = bdu.ensure_index(
            refresh=cfg.refresh_bdu,
            ca_bundle=cfg.bdu_ca_bundle,
            insecure=cfg.insecure_bdu,
        )
        bdu_map = bdu.lookup(idx, all_cves)
        meta["bdu_status"] = "ok"
        meta["bdu_hits"] = sum(len(v) for v in bdu_map.values())
    except Exception as e:
        meta["bdu_status"] = "error"
        meta["bdu_error"] = f"{type(e).__name__}: {e}"
        bdu_map = {}

    vulns: list[VulnFinding] = []
    for p in packages:
        ids = osv_map.get(p.canonical_name) or []
        osv_v = [osv_details[i] for i in ids if i in osv_details]
        if not osv_v:
            continue
        vulns.extend(_merge_vulns_for_package(p, osv_v, gh_advisories, nvd_map, bdu_map))
    
    vulns = _deduplicate_findings(vulns)

    sbom = build_cyclonedx_sbom(packages, licenses) if cfg.generate_sbom else None
    result = ScanResult(
        packages=packages,
        licenses=licenses,
        vulns=vulns,
        sbom=sbom,
        meta=meta,
    )

    exit_code = 0

    if cfg.vuln_policy.fail_on_severity:
        threshold = severity_rank(cfg.vuln_policy.fail_on_severity)
        for v in vulns:
            if severity_rank(v.severity) >= threshold:
                exit_code = 2
                break

    if exit_code == 0 and cfg.vuln_policy.fail_on_cvss is not None:
        thr = float(cfg.vuln_policy.fail_on_cvss)
        for v in vulns:
            if v.cvss is not None and v.cvss >= thr:
                exit_code = 2
                break

    lic_viol = check_license_policy(licenses, cfg.license_policy)
    if lic_viol:
        exit_code = max(exit_code, 3)

    return result, exit_code
