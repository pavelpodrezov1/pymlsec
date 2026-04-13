from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .cache import CachePaths
from .net import CachedSession, NetworkError


SPDX_FALLBACK_IDS = {
    # минимальный набор, чтобы tool работал offline
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "CDDL-1.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Unlicense",
    "CC0-1.0",
}


@dataclass
class SPDXData:
    license_ids: set[str]


def fetch_spdx_license_ids(session: CachedSession) -> SPDXData:
    """
    Берём SPDX License List Data (JSON) и кэшируем через net.py.
    Если offline/ошибка — возвращаем fallback.
    """
    url = "https://raw.githubusercontent.com/spdx/license-list-data/master/json/licenses.json"
    try:
        data = session.get_json(url, ttl_s=30 * 24 * 3600)
        ids = set()
        for item in data.get("licenses") or []:
            lid = item.get("licenseId")
            if lid:
                ids.add(str(lid))
        if ids:
            return SPDXData(license_ids=ids)
    except NetworkError:
        pass
    return SPDXData(license_ids=set(SPDX_FALLBACK_IDS))


def is_known_spdx_id(spdx: str, spdx_data: SPDXData) -> bool:
    return spdx in spdx_data.license_ids

