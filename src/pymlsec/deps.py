from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from packaging.requirements import Requirement

from .models import Package


def _normalize_name(name: str) -> str:
    """
    Нормализация имени пакета по смыслу PEP 503 без зависимости
    от packaging внутри сканируемого окружения.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _requirement_to_package(req: Requirement, source: str = "declared") -> Package:
    version = None
    spec = str(req.specifier) if req.specifier else ""
    if spec:
        exact = re.findall(r"==\s*([^\s,;]+)", spec)
        if exact:
            version = exact[0]

    return Package(
        name=req.name,
        version=version,
        requires_dist=[],
        summary=None,
        license_declared=None,
        source=source,
    )


def _dedup_packages(packages: list[Package]) -> list[Package]:
    dedup: dict[str, Package] = {}
    for pkg in packages:
        dedup[_normalize_name(pkg.name)] = pkg
    return sorted(dedup.values(), key=lambda p: _normalize_name(p.name))


def _collect_here() -> list[Package]:
    """
    Собрать список установленных пакетов в текущем интерпретаторе Python.
    """
    from importlib import metadata as im

    out: list[Package] = []

    for dist in im.distributions():
        md = dist.metadata
        name = md.get("Name") or getattr(dist, "name", None)
        if not name:
            continue

        out.append(
            Package(
                name=str(name),
                version=str(dist.version) if dist.version else None,
                requires_dist=list(dist.requires or []),
                summary=md.get("Summary"),
                license_declared=md.get("License-Expression") or md.get("License"),
                source="env",
            )
        )

    return _dedup_packages(out)


def _collect_via_python(python_exe: str) -> list[Package]:
    """
    Собрать список пакетов из другого Python-интерпретатора.
    ВАЖНО: код внутри target env не должен зависеть от packaging.
    """
    code = r'''
import json
import re
from importlib import metadata as im

def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()

out = []
for dist in im.distributions():
    md = dist.metadata
    name = md.get("Name") or getattr(dist, "name", None)
    if not name:
        continue

    out.append({
        "name": str(name),
        "version": str(dist.version) if dist.version else None,
        "requires_dist": list(dist.requires or []),
        "summary": md.get("Summary"),
        "license_declared": md.get("License-Expression") or md.get("License"),
        "source": "env",
    })

dedup = {}
for p in out:
    dedup[normalize_name(p["name"])] = p

print(json.dumps(list(dedup.values()), ensure_ascii=False))
'''
    raw = subprocess.check_output([python_exe, "-c", code], text=True)
    data = json.loads(raw)
    return [Package(**item) for item in data]


def collect_installed_packages(python_exe: str | None = None) -> list[Package]:
    if python_exe:
        return _collect_via_python(python_exe)
    return _collect_here()


def parse_requirements_file(path: Path) -> list[Requirement]:
    """
    Простой парсер requirements.txt:
    - игнорирует пустые строки/комментарии
    - поддерживает -r other.txt (рекурсивно)
    """
    reqs: list[Requirement] = []
    visited: set[Path] = set()

    def _parse_file(current: Path) -> None:
        resolved = current.resolve()
        if resolved in visited:
            return
        visited.add(resolved)

        for raw_line in _read_text(resolved).splitlines():
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            if line.startswith("-r ") or line.startswith("--requirement "):
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    nested = (resolved.parent / parts[1].strip()).resolve()
                    if nested.exists():
                        _parse_file(nested)
                continue

            if line.startswith(("-i ", "--index-url ", "--extra-index-url ", "--find-links ")):
                continue

            if line.startswith("-c ") or line.startswith("--constraint "):
                continue

            try:
                reqs.append(Requirement(line))
            except Exception:
                continue

    _parse_file(path)
    return reqs


def packages_from_requirements(path: Path) -> list[Package]:
    """
    Совместимая функция для scanner.py:
    преобразует requirements.txt в список Package.
    """
    reqs = parse_requirements_file(path)
    packages = [_requirement_to_package(req, source="declared") for req in reqs]
    return _dedup_packages(packages)


def _load_toml(path: Path) -> dict:
    """
    Загрузка TOML через tomllib (Py3.11+) или tomli как fallback.
    """
    try:
        import tomllib  # type: ignore[attr-defined]

        with path.open("rb") as f:
            return tomllib.load(f)
    except ModuleNotFoundError:
        import tomli  # type: ignore

        with path.open("rb") as f:
            return tomli.load(f)


def parse_pyproject_dependencies(path: Path) -> list[Requirement]:
    """
    Извлекает зависимости из pyproject.toml:
    - [project].dependencies
    - [project.optional-dependencies].*
    """
    data = _load_toml(path)
    reqs: list[Requirement] = []

    project = data.get("project", {}) if isinstance(data, dict) else {}

    for item in project.get("dependencies", []) or []:
        try:
            reqs.append(Requirement(item))
        except Exception:
            continue

    optional = project.get("optional-dependencies", {}) or {}
    if isinstance(optional, dict):
        for group_items in optional.values():
            for item in group_items or []:
                try:
                    reqs.append(Requirement(item))
                except Exception:
                    continue

    return reqs


def packages_from_pyproject(path: Path) -> list[Package]:
    """
    Совместимая функция для scanner.py:
    преобразует pyproject.toml в список Package.
    """
    reqs = parse_pyproject_dependencies(path)
    packages = [_requirement_to_package(req, source="declared") for req in reqs]
    return _dedup_packages(packages)


def collect_declared_packages(project_dir: Path) -> list[Package]:
    """
    Собирает пакеты из файлов зависимостей проекта.
    Поддерживает:
    - requirements.txt
    - pyproject.toml
    """
    packages: list[Package] = []

    requirements_path = project_dir / "requirements.txt"
    pyproject_path = project_dir / "pyproject.toml"

    if requirements_path.exists():
        packages.extend(packages_from_requirements(requirements_path))

    if pyproject_path.exists():
        packages.extend(packages_from_pyproject(pyproject_path))

    return _dedup_packages(packages)
