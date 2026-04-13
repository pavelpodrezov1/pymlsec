from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


SEVERITY_ORDER = ["unknown", "low", "medium", "high", "critical"]


def severity_rank(sev: str | None) -> int:
    if not sev:
        return 0
    s = str(sev).strip().lower()
    if s not in SEVERITY_ORDER:
        return 0
    return SEVERITY_ORDER.index(s)


@dataclass
class VulnPolicy:
    fail_on_severity: Optional[str] = None   # e.g. "high"
    fail_on_cvss: Optional[float] = None     # e.g. 7.0


@dataclass
class LicensePolicy:
    deny: set[str] = field(default_factory=set)
    allow: set[str] = field(default_factory=set)
    fail_on_unknown: bool = False


@dataclass
class ScanConfig:
    mode: str = "auto"  # auto|env|requirements|pyproject
    target: str = "."
    python_exe: Optional[str] = None

    output_dir: str = "pymlsec-out"
    output_format: str = "both"  # json|text|both
    generate_sbom: bool = True

    offline: bool = False

    github_token: Optional[str] = None
    nvd_api_key: Optional[str] = None

    refresh_bdu: bool = False
    bdu_ca_bundle: Optional[str] = None
    insecure_bdu: bool = False

    vuln_policy: VulnPolicy = field(default_factory=VulnPolicy)
    license_policy: LicensePolicy = field(default_factory=LicensePolicy)

    use_pypi_fallback: bool = True

    def apply_policy_file(self, path: Path) -> None:
        try:
            import tomllib
        except Exception:  # pragma: no cover
            import tomli as tomllib  # type: ignore

        data = tomllib.loads(path.read_text(encoding="utf-8"))

        v = data.get("vulnerabilities") or {}
        if "fail_on_severity" in v:
            self.vuln_policy.fail_on_severity = v.get("fail_on_severity")
        if "fail_on_cvss" in v:
            self.vuln_policy.fail_on_cvss = float(v.get("fail_on_cvss"))

        l = data.get("licenses") or {}
        if "deny" in l:
            self.license_policy.deny = set(l.get("deny") or [])
        if "allow" in l:
            self.license_policy.allow = set(l.get("allow") or [])
        if "fail_on_unknown" in l:
            self.license_policy.fail_on_unknown = bool(l.get("fail_on_unknown"))

