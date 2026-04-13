from __future__ import annotations

from packaging.utils import canonicalize_name


def purl_pypi(name: str, version: str | None = None) -> str:
    """
    Package URL (purl) для PyPI.
    Пример: pkg:pypi/requests@2.31.0
    """
    n = canonicalize_name(name)
    if version:
        return f"pkg:pypi/{n}@{version}"
    return f"pkg:pypi/{n}"

