from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .net import CachedSession, NetworkError


@dataclass
class PyPIMetadata:
    name: str
    license: Optional[str]
    classifiers: list[str]


class PyPIClient:
    def __init__(self, session: CachedSession) -> None:
        self.s = session

    def get_project(self, name: str) -> Optional[PyPIMetadata]:
        """
        PyPI JSON API: https://pypi.org/pypi/<project>/json
        """
        url = f"https://pypi.org/pypi/{name}/json"
        try:
            data: Any = self.s.get_json(url, ttl_s=30 * 24 * 3600)
        except NetworkError:
            return None

        info = data.get("info") or {}
        license_str = info.get("license")
        classifiers = list(info.get("classifiers") or [])
        return PyPIMetadata(name=str(info.get("name") or name), license=license_str, classifiers=classifiers)

