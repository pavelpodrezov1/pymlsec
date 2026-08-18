from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .net import CachedSession, NetworkError


@dataclass
class PyPIMetadata:
    name: str
    license: Optional[str]
    license_expression: Optional[str]
    classifiers: list[str]


class PyPIClient:
    def __init__(self, session: CachedSession) -> None:
        self.s = session

    def get_project(
        self,
        name: str,
        version: Optional[str] = None,
    ) -> Optional[PyPIMetadata]:
        """
        Получение лицензионных метаданных из PyPI.

        Сначала запрашивается конкретная проверяемая версия пакета.
        Если она недоступна, используется metadata последней версии.
        """

        urls: list[str] = []

        if version:
            urls.append(
                f"https://pypi.org/pypi/{name}/{version}/json"
            )

        urls.append(
            f"https://pypi.org/pypi/{name}/json"
        )

        for url in urls:
            try:
                data: Any = self.s.get_json(
                    url,
                    ttl_s=30 * 24 * 3600,
                )
            except NetworkError:
                continue

            info = data.get("info") or {}

            return PyPIMetadata(
                name=str(info.get("name") or name),
                license=info.get("license"),
                license_expression=info.get("license_expression"),
                classifiers=list(info.get("classifiers") or []),
            )

        return None