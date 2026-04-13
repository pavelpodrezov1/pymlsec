from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


def normalize_package_name(name: str) -> str:
    """
    Нормализация имени пакета в стиле PEP 503:
    -, _, . -> -
    lowercase
    """
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class Package:
    name: str
    version: str | None = None
    requires_dist: list[str] = field(default_factory=list)
    summary: str | None = None
    license_declared: str | None = None
    source: str = "unknown"

    @property
    def canonical_name(self) -> str:
        return normalize_package_name(self.name)


@dataclass
class VulnerabilityRecord:
    vuln_id: str
    source: str
    package_name: str
    affected_version: str | None = None
    severity: str | None = None
    cvss_score: float | None = None
    summary: str | None = None
    references: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class LicenseRecord:
    package_name: str
    license_id: str | None = None
    license_name: str | None = None
    risk_level: str = "unknown"
    compatible: bool | None = None
    notes: str | None = None


@dataclass
class ScanStats:
    packages_total: int = 0
    vulnerabilities_total: int = 0
    licenses_total: int = 0
    critical_total: int = 0
    high_total: int = 0
    medium_total: int = 0
    low_total: int = 0


@dataclass
class ScanResult:
    packages: list[Package] = field(default_factory=list)
    vulnerabilities: list[VulnerabilityRecord] = field(default_factory=list)
    licenses: list[LicenseRecord] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    sbom: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)
