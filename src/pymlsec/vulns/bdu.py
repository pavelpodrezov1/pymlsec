from __future__ import annotations

import json
import re
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..cache import CachePaths
from ..net import CachedSession


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
BDU_RE = re.compile(r"\b(?:BDU:)?(\d{4}-\d{5})\b")


@dataclass
class BDUIndex:
    cve_to_bdu: dict[str, list[str]]


class BDUClient:
    def __init__(self, session: CachedSession, cache: CachePaths) -> None:
        self.s = session
        self.cache = cache
        self.feed_url = "https://bdu.fstec.ru/files/documents/vulxml.zip"

    def ensure_index(
        self,
        refresh: bool = False,
        ca_bundle: Optional[str] = None,
        insecure: bool = False,
    ) -> BDUIndex:
        idx_path = self.cache.bdu / "cve_to_bdu.json"
        zip_path = self.cache.bdu / "vulxml.zip"

        if idx_path.exists() and not refresh:
            try:
                return BDUIndex(cve_to_bdu=json.loads(idx_path.read_text(encoding="utf-8")))
            except Exception:
                pass

        if insecure:
            verify: bool | str = False
        elif ca_bundle:
            verify = ca_bundle
        else:
            verify = True

        ttl = 0 if refresh else 7 * 24 * 3600
        self.s.download(self.feed_url, zip_path, ttl_s=ttl, verify=verify)

        cve_to_bdu = self._build_index_from_zip(zip_path)
        idx_path.write_text(json.dumps(cve_to_bdu, ensure_ascii=False, indent=2), encoding="utf-8")
        return BDUIndex(cve_to_bdu=cve_to_bdu)

    def lookup(self, idx: BDUIndex, cve_ids: set[str]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for cve in cve_ids:
            bdu = idx.cve_to_bdu.get(cve)
            if bdu:
                out[cve] = list(bdu)
        return out

    def _build_index_from_zip(self, zip_path: Path) -> dict[str, list[str]]:
        with zipfile.ZipFile(zip_path, "r") as z:
            xml_name = None
            for name in z.namelist():
                if name.endswith("export/export.xml"):
                    xml_name = name
                    break

            if not xml_name:
                for name in z.namelist():
                    if name.lower().endswith(".xml"):
                        xml_name = name
                        break

            if not xml_name:
                return {}

            with z.open(xml_name, "r") as f:
                return self._iterparse_cve_map(f)

    def _iterparse_cve_map(self, fileobj) -> dict[str, list[str]]:
        import xml.etree.ElementTree as ET

        cve_to_bdu: dict[str, set[str]] = defaultdict(set)

        stack = []
        context = ET.iterparse(fileobj, events=("start", "end"))

        for event, elem in context:
            if event == "start":
                stack.append(elem.tag)
                continue

            depth = len(stack)
            if 2 <= depth <= 4:
                text = " ".join((t.strip() for t in elem.itertext() if t and t.strip()))
                cves = set(CVE_RE.findall(text))
                bdu_ids = set(BDU_RE.findall(text))
                if cves and bdu_ids:
                    for cve in cves:
                        for bdu_id in bdu_ids:
                            cve_to_bdu[cve].add(bdu_id)
                elem.clear()

            stack.pop()

        return {k: sorted(v) for k, v in cve_to_bdu.items()}
