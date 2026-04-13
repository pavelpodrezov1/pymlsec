from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path


def cache_root() -> Path:
    """
    Возвращает каталог кэша.
    На Linux используем XDG_CACHE_HOME или ~/.cache.
    """
    base = os.environ.get("XDG_CACHE_HOME")
    if base:
        root = Path(base)
    else:
        root = Path.home() / ".cache"
    d = root / "pymlsec"
    d.mkdir(parents=True, exist_ok=True)
    return d


def now_ts() -> int:
    return int(time.time())


@dataclass(frozen=True)
class CachePaths:
    root: Path

    @property
    def http(self) -> Path:
        p = self.root / "http"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def bdu(self) -> Path:
        p = self.root / "bdu"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def spdx(self) -> Path:
        p = self.root / "spdx"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def pypi(self) -> Path:
        p = self.root / "pypi"
        p.mkdir(parents=True, exist_ok=True)
        return p

