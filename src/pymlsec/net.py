from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

import requests

from .cache import CachePaths, now_ts


class NetworkError(RuntimeError):
    pass


@dataclass
class CachedSession:
    """
    Минимальный HTTP клиент с файловым кэшем.

    - кэшируем JSON (GET/POST)
    - кэшируем бинарные скачивания (download)
    - offline=True: только чтение из кэша
    """
    cache: CachePaths
    offline: bool = False
    user_agent: str = "pymlsec/0.1.0"
    timeout_s: int = 30

    def _key(self, method: str, url: str, params: Optional[Mapping[str, Any]], body: Any) -> str:
        blob = {
            "method": method.upper(),
            "url": url,
            "params": params or {},
            "body": body,
        }
        raw = json.dumps(blob, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _read_json_cache(self, key: str, ttl_s: int) -> Optional[Any]:
        p = self.cache.http / f"{key}.json"
        if not p.exists():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
        ts = int(data.get("ts", 0))
        if ttl_s >= 0 and (now_ts() - ts) > ttl_s:
            return None
        return data.get("payload")

    def _write_json_cache(self, key: str, payload: Any) -> None:
        p = self.cache.http / f"{key}.json"
        wrapper = {"ts": now_ts(), "payload": payload}
        p.write_text(json.dumps(wrapper, ensure_ascii=False, indent=2), encoding="utf-8")

    def get_json(
        self,
        url: str,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        ttl_s: int = 24 * 3600,
    ) -> Any:
        key = self._key("GET", url, params, None)
        cached = self._read_json_cache(key, ttl_s)
        if cached is not None:
            return cached
        if self.offline:
            raise NetworkError(f"Offline режим: нет кэша для GET {url}")

        h = {"User-Agent": self.user_agent}
        if headers:
            h.update(dict(headers))

        r = requests.get(url, params=params, headers=h, timeout=self.timeout_s)
        if r.status_code >= 400:
            raise NetworkError(f"GET {url} failed: HTTP {r.status_code}: {r.text[:200]}")
        payload = r.json()
        self._write_json_cache(key, payload)
        return payload

    def post_json(
        self,
        url: str,
        body: Any,
        headers: Optional[Mapping[str, str]] = None,
        ttl_s: int = 24 * 3600,
    ) -> Any:
        key = self._key("POST", url, None, body)
        cached = self._read_json_cache(key, ttl_s)
        if cached is not None:
            return cached
        if self.offline:
            raise NetworkError(f"Offline режим: нет кэша для POST {url}")

        h = {"User-Agent": self.user_agent, "Content-Type": "application/json"}
        if headers:
            h.update(dict(headers))

        r = requests.post(url, data=json.dumps(body), headers=h, timeout=self.timeout_s)
        if r.status_code >= 400:
            raise NetworkError(f"POST {url} failed: HTTP {r.status_code}: {r.text[:200]}")
        payload = r.json()
        self._write_json_cache(key, payload)
        return payload

    def download(
        self,
        url: str,
        out_path: Path,
        headers: Optional[Mapping[str, str]] = None,
        ttl_s: int = 7 * 24 * 3600,
        verify: bool | str = True,
    ) -> Path:
        """
        Скачивает файл с кэшированием по mtime.

        verify:
        - True  -> обычная TLS-проверка
        - False -> без TLS-проверки
        - str   -> путь к CA bundle PEM
        """
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if out_path.exists() and ttl_s >= 0:
            age = int(time.time()) - int(out_path.stat().st_mtime)
            if age <= ttl_s:
                return out_path

        if self.offline and not out_path.exists():
            raise NetworkError(f"Offline режим: нет кэша для download {url}")

        h = {"User-Agent": self.user_agent}
        if headers:
            h.update(dict(headers))

        r = requests.get(
            url,
            headers=h,
            timeout=self.timeout_s,
            stream=True,
            verify=verify,
        )
        if r.status_code >= 400:
            raise NetworkError(f"DOWNLOAD {url} failed: HTTP {r.status_code}")

        with out_path.open("wb") as f:
            for chunk in r.iter_content(chunk_size=1024 * 128):
                if chunk:
                    f.write(chunk)

        return out_path
