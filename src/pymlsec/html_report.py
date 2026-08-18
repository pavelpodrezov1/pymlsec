from __future__ import annotations

from datetime import datetime, timezone
from html import escape


def _normalize_severity(sev: str | None) -> str:
    if sev is None:
        return "unknown"

    value = str(sev).strip().lower()

    if value in {"", "none", "null", "n/a", "na", "unknown"}:
        return "unknown"

    if value in {"low", "medium", "high", "critical"}:
        return value

    return "unknown"


def _severity_rank(sev: str | None) -> int:
    order = {
        "unknown": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }
    return order[_normalize_severity(sev)]

def _summarize(result) -> dict:
    max_cvss = None
    max_sev = "unknown"

    for v in result.vulns:
        if v.cvss is not None:
            max_cvss = v.cvss if max_cvss is None else max(max_cvss, v.cvss)

        if _severity_rank(v.severity) > _severity_rank(max_sev):
            max_sev = v.severity

    lic_unresolved = sum(
        1
        for l in result.licenses
        if l.spdx is None and bool(getattr(l, "raw", None))
    )

    lic_unknown = sum(
        1
        for l in result.licenses
        if l.spdx is None and not bool(getattr(l, "raw", None))
    )

    lic_high = sum(1 for l in result.licenses if l.risk == "high")

    return {
        "packages": len(result.packages),
        "vulnerabilities": len(result.vulns),
        "max_severity": max_sev,
        "max_cvss": max_cvss,
        "licenses_unresolved": lic_unresolved,
        "licenses_unknown": lic_unknown,
        "licenses_high_risk": lic_high,
    }


def _sev_class(sev: str | None) -> str:
    return _normalize_severity(sev)

def _severity_ru(sev: str | None) -> str:
    mapping = {
        "critical": "критическая",
        "high": "высокая",
        "medium": "средняя",
        "low": "низкая",
        "unknown": "не определена",
    }
    return mapping[_normalize_severity(sev)]

def _risk_ru(risk: str | None) -> str:
    mapping = {
        "high": "высокий",
        "medium": "средний",
        "low": "низкий",
        "unknown": "не определён",
    }
    return mapping.get((risk or "unknown").lower(), str(risk or "unknown"))


def _risk_class(risk: str | None) -> str:
    risk = (risk or "unknown").lower()
    if risk not in {"unknown", "low", "medium", "high"}:
        return "unknown"
    return risk


def _license_status(l) -> tuple[str, str]:
    if l.spdx:
        return str(l.spdx), ""

    raw = getattr(l, "raw", None)
    if raw:
        return "SPDX требует уточнения", str(raw)

    return "Лицензия не определена", ""



def _cvss_card_class(value: float | None) -> str:
    if value is None:
        return "neutral"
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "danger"
    if value >= 4.0:
        return "warning"
    if value > 0:
        return "success"
    return "success"


def _severity_card_class(sev: str | None) -> str:
    normalized = _normalize_severity(sev)
    return {
        "critical": "critical",
        "high": "danger",
        "medium": "warning",
        "low": "success",
        "unknown": "neutral",
    }[normalized]


def _mode_label(mode: object) -> str:
    value = str(mode or "unknown")
    return {
        "requirements": "requirements.txt",
        "pyproject": "pyproject.toml",
        "env": "Python-окружение",
        "auto": "автоматический",
    }.get(value, value)


def _source_label(source: str) -> str:
    return {
        "OSV": "OSV",
        "GHA": "GitHub Advisory",
        "NVD": "NVD",
        "BDU": "БДУ ФСТЭК",
    }.get(source, source)

def render_html(result) -> str:
    s = _summarize(result)

    vulnerable_packages = {
        v.package.lower()
        for v in result.vulns
    }

    source_counts: dict[str, int] = {}
    for vuln in result.vulns:
        for source in vuln.sources:
            source_counts[source] = source_counts.get(source, 0) + 1


    vuln_rows = []
    for v in sorted(
        result.vulns,
        key=lambda x: (
            _severity_rank(x.severity),
            x.cvss if x.cvss is not None else -1.0,
            x.package.lower(),
        ),
        reverse=True,
    ):
        severity_rank = _severity_rank(v.severity)
        cvss_value = -1.0 if v.cvss is None else float(v.cvss)

        if v.cvss is None:
            cvss_html = (
                '<span class="cvss-missing" '
                'title="Категория серьёзности определена источником, '
                'но числовая оценка CVSS отсутствует">—</span>'
            )
        else:
            cvss_html = escape(str(v.cvss))

        vuln_rows.append(
            f'''
            <tr
                data-package="{escape(v.package.lower())}"
                data-severity="{severity_rank}"
                data-cvss="{cvss_value}"
            >
                <td class="notranslate tech">{escape(v.package)}</td>
                <td class="notranslate tech">{escape(str(v.version))}</td>
                <td>
                    <span class="sev {_sev_class(v.severity)}">
                        {escape(_severity_ru(v.severity))}
                    </span>
                </td>
                <td class="tech">{cvss_html}</td>
                <td class="notranslate tech">{escape(", ".join(v.sources))}</td>
                <td class="notranslate tech ids">{escape(", ".join(v.ids))}</td>
                <td>{escape(v.summary)}</td>
            </tr>
            '''
        )

    license_rows = []
    for l in sorted(
        result.licenses,
        key=lambda x: (
            0 if x.risk == "high" else
            1 if x.risk == "medium" else
            2 if x.risk == "unknown" else 3,
            x.package.lower(),
        ),
    ):
        license_status, raw_metadata = _license_status(l)

        if l.spdx:
            status_html = (
                f'<span class="license-ok notranslate">{escape(license_status)}</span>'
            )
        elif raw_metadata:
            status_html = (
                f'<span class="license-review">{escape(license_status)}</span>'
            )
        else:
            status_html = (
                f'<span class="license-unknown">{escape(license_status)}</span>'
            )

        raw_html = (
            f'<span class="notranslate tech">{escape(raw_metadata)}</span>'
            if raw_metadata
            else '<span class="muted">—</span>'
        )

        license_rows.append(
            f'''
            <tr>
                <td class="notranslate tech">{escape(l.package)}</td>
                <td class="notranslate tech">{escape(str(l.version))}</td>
                <td>{status_html}</td>
                <td>{raw_html}</td>
                <td>
                    <span class="risk {_risk_class(l.risk)}">
                        {escape(_risk_ru(l.risk))}
                    </span>
                </td>
                <td class="notranslate tech">{escape(l.source)}</td>
            </tr>
            '''
        )

    meta = getattr(result, "meta", {}) or {}
    mode = _mode_label(meta.get("mode"))

    osv_count = source_counts.get("OSV", 0)
    gha_count = source_counts.get("GHA", 0)
    nvd_count = source_counts.get("NVD", 0)
    bdu_count = source_counts.get("BDU", 0)

    meta_html = f"""
    <h2>Параметры анализа</h2>
    <div class="analysis-info">
        <div class="analysis-item">
            <div class="analysis-label">Режим анализа</div>
            <div class="analysis-value notranslate tech">{escape(mode)}</div>
        </div>

        <div class="analysis-item source-card">
            <div class="analysis-label">OSV</div>
            <div class="analysis-value">{osv_count}</div>
        </div>

        <div class="analysis-item source-card">
            <div class="analysis-label">GitHub Advisory</div>
            <div class="analysis-value">{gha_count}</div>
        </div>

        <div class="analysis-item source-card">
            <div class="analysis-label">NVD</div>
            <div class="analysis-value">{nvd_count}</div>
        </div>

        <div class="analysis-item source-card">
            <div class="analysis-label">БДУ ФСТЭК</div>
            <div class="analysis-value">{bdu_count}</div>
        </div>

        <div class="analysis-item">
            <div class="analysis-label">Пакетов с уязвимостями</div>
            <div class="analysis-value">{len(vulnerable_packages)} из {s["packages"]}</div>
        </div>
    </div>
    """

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    max_cvss_text = "—" if s["max_cvss"] is None else str(s["max_cvss"])

    return f'''<!doctype html>
<html lang="ru" translate="no">
<head>
<meta charset="utf-8">
<meta name="google" content="notranslate">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Отчёт pymlsec</title>
<style>
:root {{
    color-scheme: light;
}}

* {{
    box-sizing: border-box;
}}

body {{
    font-family: Arial, Helvetica, sans-serif;
    margin: 28px;
    color: #1f2937;
    background: #ffffff;
}}

h1 {{
    margin: 0 0 8px 0;
    font-size: 30px;
}}

h2 {{
    margin-top: 28px;
    margin-bottom: 10px;
    font-size: 22px;
}}

table {{
    border-collapse: collapse;
    width: 100%;
    margin-top: 10px;
    margin-bottom: 24px;
}}

th, td {{
    border: 1px solid #d0d7de;
    padding: 8px 9px;
    text-align: left;
    vertical-align: top;
    font-size: 13px;
}}

th {{
    background: #f3f4f6;
    font-weight: 700;
}}

tr:nth-child(even) td {{
    background: #fcfcfd;
}}

.summary {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
    margin: 18px 0 26px 0;
}}

.card {{
    border: 1px solid #d0d7de;
    border-radius: 10px;
    padding: 13px 14px;
    background: #fafafa;
}}

.card .label {{
    font-size: 12px;
    color: #5f6773;
}}

.card .value {{
    font-size: 22px;
    font-weight: 700;
    margin-top: 6px;
}}

.tech {{
    font-family: Consolas, "Courier New", monospace;
}}

.ids {{
    word-break: break-word;
}}

.sev, .risk {{
    display: inline-block;
    padding: 3px 8px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 12px;
    white-space: nowrap;
}}

.sev.critical {{ background: #7f1d1d; color: #fff; }}
.sev.high {{ background: #b91c1c; color: #fff; }}
.sev.medium {{ background: #f59e0b; color: #111827; }}
.sev.low {{ background: #10b981; color: #fff; }}
.sev.unknown {{ background: #9ca3af; color: #fff; }}

.risk.high {{ background: #b91c1c; color: #fff; }}
.risk.medium {{ background: #f59e0b; color: #111827; }}
.risk.low {{ background: #10b981; color: #fff; }}
.risk.unknown {{ background: #9ca3af; color: #fff; }}

.license-ok {{
    display: inline-block;
    padding: 3px 8px;
    border-radius: 6px;
    background: #dcfce7;
    color: #166534;
    font-weight: 700;
}}

.license-review {{
    display: inline-block;
    padding: 3px 8px;
    border-radius: 6px;
    background: #fef3c7;
    color: #92400e;
    font-weight: 700;
}}

.license-unknown {{
    display: inline-block;
    padding: 3px 8px;
    border-radius: 6px;
    background: #fee2e2;
    color: #991b1b;
    font-weight: 700;
}}

.muted, small.muted {{
    color: #6b7280;
}}

.analysis-info {{
    display: grid;
    grid-template-columns: repeat(6, minmax(150px, 1fr));
    gap: 12px;
    margin: 10px 0 26px 0;
}}

.analysis-item {{
    border: 1px solid #d0d7de;
    border-radius: 9px;
    padding: 12px 14px;
    background: #f8fafc;
}}

.analysis-label {{
    font-size: 12px;
    color: #64748b;
    margin-bottom: 6px;
}}

.analysis-value {{
    font-size: 14px;
    font-weight: 700;
    line-height: 1.4;
}}

.source-card .analysis-value {{
    font-size: 20px;
}}


.cvss-missing {{
    color: #6b7280;
    font-weight: 700;
    cursor: help;
}}

th.sortable {{
    cursor: pointer;
    user-select: none;
    position: relative;
    padding-right: 24px;
    transition: background-color 0.12s ease;
}}

th.sortable:hover {{
    background: #e8edf3;
}}

th.sortable::after {{
    content: "↕";
    position: absolute;
    right: 8px;
    color: #94a3b8;
    font-size: 12px;
}}

th.sortable[data-direction="asc"]::after {{
    content: "↑";
    color: #334155;
}}

th.sortable[data-direction="desc"]::after {{
    content: "↓";
    color: #334155;
}}

.card {{
    border-width: 1px;
    border-style: solid;
}}

.card.info {{
    background: #eff6ff;
    border-color: #bfdbfe;
}}

.card.success {{
    background: #ecfdf5;
    border-color: #a7f3d0;
}}

.card.warning {{
    background: #fffbeb;
    border-color: #fde68a;
}}

.card.danger {{
    background: #fff1f2;
    border-color: #fecdd3;
}}

.card.critical {{
    background: #fef2f2;
    border-color: #fca5a5;
}}

.card.critical .value {{
    color: #991b1b;
}}

.card.danger .value {{
    color: #b91c1c;
}}

.card.warning .value {{
    color: #92400e;
}}

.card.success .value {{
    color: #047857;
}}

@media (max-width: 900px) {{
    body {{
        margin: 16px;
    }}

    .analysis-info {{
        grid-template-columns: 1fr;
    }}

    table {{
        display: block;
        overflow-x: auto;
        white-space: nowrap;
    }}
}}
</style>
</head>
<body>
    <h1>Отчёт pymlsec</h1>
    <small class="muted">Дата формирования: {escape(now)}</small>

    <div class="summary">
        <div class="card info">
            <div class="label">Проверено пакетов</div>
            <div class="value">{s["packages"]}</div>
        </div>

        <div class="card {_severity_card_class(s["max_severity"]) if s["vulnerabilities"] else "success"}">
            <div class="label">Уникальных уязвимостей</div>
            <div class="value">{s["vulnerabilities"]}</div>
        </div>

        <div class="card {_severity_card_class(s["max_severity"])}">
            <div class="label">Максимальная серьёзность</div>
            <div class="value">{escape(_severity_ru(s["max_severity"]))}</div>
        </div>

        <div class="card {_cvss_card_class(s["max_cvss"])}">
            <div class="label">Максимальный CVSS</div>
            <div class="value">{escape(max_cvss_text)}</div>
        </div>

        <div class="card {"warning" if s["licenses_unresolved"] else "success"}">
            <div class="label">SPDX требует уточнения</div>
            <div class="value">{s["licenses_unresolved"]}</div>
        </div>

        <div class="card {"danger" if s["licenses_unknown"] else "success"}">
            <div class="label">Нет данных о лицензии</div>
            <div class="value">{s["licenses_unknown"]}</div>
        </div>

        <div class="card {"danger" if s["licenses_high_risk"] else "success"}">
            <div class="label">Лицензии высокого риска</div>
            <div class="value">{s["licenses_high_risk"]}</div>
        </div>
    </div>

    {meta_html}

    <h2>Уязвимости</h2>

    <table id="vulnerability-table">
        <thead>
            <tr>
                <th class="sortable" data-sort-type="text" onclick="sortTable('vulnerability-table', 0, this)">Пакет</th>
                <th class="sortable" data-sort-type="version" onclick="sortTable('vulnerability-table', 1, this)">Версия</th>
                <th class="sortable" data-sort-type="severity" onclick="sortTable('vulnerability-table', 2, this)">Серьёзность</th>
                <th class="sortable" data-sort-type="number" onclick="sortTable('vulnerability-table', 3, this)">CVSS</th>
                <th class="sortable" data-sort-type="text" onclick="sortTable('vulnerability-table', 4, this)">Источники</th>
                <th class="sortable" data-sort-type="text" onclick="sortTable('vulnerability-table', 5, this)">Идентификаторы</th>
                <th class="sortable" data-sort-type="text" onclick="sortTable('vulnerability-table', 6, this)">Краткое описание</th>
            </tr>
        </thead>
        <tbody>
            {"".join(vuln_rows) if vuln_rows else '<tr><td colspan="7">Уязвимости не обнаружены</td></tr>'}
        </tbody>
    </table>

    <h2>Лицензии</h2>

    <table id="license-table">
        <thead>
            <tr>
                <th class="sortable" data-sort-type="text" onclick="sortTable('license-table', 0, this)">Пакет</th>
                <th class="sortable" data-sort-type="version" onclick="sortTable('license-table', 1, this)">Версия</th>
                <th class="sortable" data-sort-type="text" onclick="sortTable('license-table', 2, this)">SPDX / статус</th>
                <th class="sortable" data-sort-type="text" onclick="sortTable('license-table', 3, this)">Исходные метаданные</th>
                <th class="sortable" data-sort-type="risk" onclick="sortTable('license-table', 4, this)">Риск</th>
                <th class="sortable" data-sort-type="text" onclick="sortTable('license-table', 5, this)">Источник</th>
            </tr>
        </thead>
        <tbody>
            {"".join(license_rows) if license_rows else '<tr><td colspan="6">Данные о лицензиях отсутствуют</td></tr>'}
        </tbody>
    </table>

<script>
const severityOrder = {{
    "не определена": 0,
    "unknown": 0,
    "none": 0,
    "низкая": 1,
    "low": 1,
    "средняя": 2,
    "medium": 2,
    "высокая": 3,
    "high": 3,
    "критическая": 4,
    "critical": 4
}};

const riskOrder = {{
    "не определён": 0,
    "unknown": 0,
    "низкий": 1,
    "low": 1,
    "средний": 2,
    "medium": 2,
    "высокий": 3,
    "high": 3
}};

function cellText(row, index) {{
    const cell = row.cells[index];
    return cell ? cell.innerText.trim() : "";
}}

function valueForSort(row, columnIndex, type) {{
    const text = cellText(row, columnIndex);
    const normalized = text.toLowerCase();

    if (type === "number") {{
        if (!text || text === "—" || text === "-") {{
            return null;
        }}

        const value = Number.parseFloat(text.replace(",", "."));
        return Number.isNaN(value) ? null : value;
    }}

    if (type === "severity") {{
        return severityOrder[normalized] ?? 0;
    }}

    if (type === "risk") {{
        return riskOrder[normalized] ?? 0;
    }}

    if (type === "version") {{
        return normalized;
    }}

    return normalized;
}}

function compareValues(a, b, type, direction) {{
    // Неизвестные числовые значения всегда оставляем внизу.
    if (a === null && b === null) return 0;
    if (a === null) return 1;
    if (b === null) return -1;

    let comparison = 0;

    if (type === "number" || type === "severity" || type === "risk") {{
        comparison = a - b;
    }} else if (type === "version") {{
        comparison = String(a).localeCompare(
            String(b),
            undefined,
            {{ numeric: true, sensitivity: "base" }}
        );
    }} else {{
        comparison = String(a).localeCompare(
            String(b),
            undefined,
            {{ numeric: true, sensitivity: "base" }}
        );
    }}

    return direction === "asc" ? comparison : -comparison;
}}

function sortTable(tableId, columnIndex, header) {{
    const table = document.getElementById(tableId);
    if (!table || !table.tBodies.length) return;

    const tbody = table.tBodies[0];
    const rows = Array.from(tbody.rows);
    if (rows.length < 2) return;

    const headers = Array.from(table.querySelectorAll("th.sortable"));

    const currentDirection = header.dataset.direction;
    const type = header.dataset.sortType || "text";

    let direction;
    if (currentDirection === "asc") {{
        direction = "desc";
    }} else if (currentDirection === "desc") {{
        direction = "asc";
    }} else {{
        direction = (type === "number" || type === "severity" || type === "risk")
            ? "desc"
            : "asc";
    }}

    headers.forEach(item => {{
        if (item !== header) {{
            delete item.dataset.direction;
        }}
    }});

    header.dataset.direction = direction;

    rows.sort((rowA, rowB) => {{
        const a = valueForSort(rowA, columnIndex, type);
        const b = valueForSort(rowB, columnIndex, type);

        const primary = compareValues(a, b, type, direction);
        if (primary !== 0) return primary;

        // Стабильный и понятный дополнительный порядок:
        // при одинаковом значении сортируем по имени пакета.
        const packageA = cellText(rowA, 0).toLowerCase();
        const packageB = cellText(rowB, 0).toLowerCase();

        return packageA.localeCompare(
            packageB,
            undefined,
            {{ numeric: true, sensitivity: "base" }}
        );
    }});

    rows.forEach(row => tbody.appendChild(row));
}}
</script>

</body>
</html>
'''
