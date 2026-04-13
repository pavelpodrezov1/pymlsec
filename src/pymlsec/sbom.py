from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from .deps import Package
from .licenses import LicenseFinding
from .purl import purl_pypi
from . import __version__


def build_cyclonedx_sbom(packages: list[Package], license_findings: list[LicenseFinding]) -> dict[str, Any]:
    """
    Минимальный CycloneDX JSON (на практике достаточно для CI/CD и дальнейшей интеграции).
    """
    lic_map = {lf.package.lower(): lf for lf in license_findings}

    components: list[dict[str, Any]] = []
    for p in packages:
        c: dict[str, Any] = {
            "type": "library",
            "name": p.name,
        }
        if p.version:
            c["version"] = p.version
        c["purl"] = purl_pypi(p.name, p.version) if p.version else purl_pypi(p.name)
        lf = lic_map.get(p.name.lower())
        if lf and lf.spdx:
            c["licenses"] = [{"license": {"id": lf.spdx}}]
        components.append(c)

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
            "tools": [
                {
                    "vendor": "pymlsec",
                    "name": "pymlsec",
                    "version": __version__,
                }
            ],
        },
        "components": components,
    }
    return bom

