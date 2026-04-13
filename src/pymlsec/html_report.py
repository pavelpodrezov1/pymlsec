from __future__ import annotations

from datetime import datetime, timezone
from html import escape


def _severity_rank(sev: str | None) -> int:
    order = ["unknown", "low", "medium", "high", "critical"]
    if not sev:
        return 0
    sev = str(sev).strip().lower()
    return order.index(sev) if sev in order else 0


def _summarize(result) -> dict:
    max_cvss = None
    max_sev = "unknown"

    for v in result.vulns:
        if v.cvss is not None:
            max_cvss = v.cvss if max_cvss is None else max(max_cvss, v.cvss)
        if _severity_rank(v.severity) > _severity_rank(max_sev):
            max_sev = v.severity

    lic_unknown = sum(1 for l in result.licenses if l.spdx is None)
    lic_high = sum(1 for l in result.licenses if l.risk == "high")

    return {
        "packages": len(result.packages),
        "vulnerabilities": len(result.vulns),
        "max_severity": max_sev,
        "max_cvss": max_cvss,
        "licenses_unknown": lic_unknown,
        "licenses_high_risk": lic_high,
    }


def _sev_class(sev: str | None) -> str:
    sev = (sev or "unknown").lower()
    if sev not in {"unknown", "low", "medium", "high", "critical"}:
        return "unknown"
    return sev


def render_html(result) -> str:
    s = _summarize(result)

    vuln_rows = []
    for v in sorted(
        result.vulns,
        key=lambda x: (x.cvss if x.cvss is not None else -1.0, _severity_rank(x.severity)),
        reverse=True,
    ):
        vuln_rows.append(
            f"""
            <tr>
                <td>{escape(v.package)}</td>
                <td>{escape(str(v.version))}</td>
                <td><span class="sev {_sev_class(v.severity)}">{escape(v.severity)}</span></td>
                <td>{escape("" if v.cvss is None else str(v.cvss))}</td>
                <td>{escape(", ".join(v.sources))}</td>
                <td>{escape(", ".join(v.ids))}</td>
                <td>{escape(v.summary)}</td>
            </tr>
            """
        )

    license_rows = []
    for l in sorted(result.licenses, key=lambda x: (x.risk, x.package)):
        license_rows.append(
            f"""
            <tr>
                <td>{escape(l.package)}</td>
                <td>{escape(str(l.version))}</td>
                <td>{escape("" if l.spdx is None else str(l.spdx))}</td>
                <td>{escape(l.risk)}</td>
                <td>{escape(l.source)}</td>
            </tr>
            """
        )

    meta_html = ""
    if getattr(result, "meta", None):
        items = []
        for key, value in result.meta.items():
            items.append(
                f"<tr><td>{escape(str(key))}</td><td>{escape(str(value))}</td></tr>"
            )
        meta_html = f"""
        <h2>Runtime info</h2>
        <table>
            <tr><th>Key</th><th>Value</th></tr>
            {''.join(items)}
        </table>
        """

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>pymlsec report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    margin: 32px;
    color: #222;
}}
h1, h2 {{
    margin-top: 24px;
}}
table {{
    border-collapse: collapse;
    width: 100%;
    margin-top: 12px;
    margin-bottom: 24px;
}}
th, td {{
    border: 1px solid #d0d7de;
    padding: 8px;
    text-align: left;
    vertical-align: top;
    font-size: 13px;
}}
th {{
    background: #f3f4f6;
}}
.summary {{
    display: grid;
    grid-template-columns: repeat(3, minmax(180px, 1fr));
    gap: 12px;
    margin: 16px 0 24px 0;
}}
.card {{
    border: 1px solid #d0d7de;
    border-radius: 8px;
    padding: 12px;
    background: #fafafa;
}}
.card .label {{
    font-size: 12px;
    color: #666;
}}
.card .value {{
    font-size: 22px;
    font-weight: 700;
    margin-top: 6px;
}}
.sev {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 12px;
}}
.sev.critical {{ background: #7f1d1d; color: #fff; }}
.sev.high {{ background: #b91c1c; color: #fff; }}
.sev.medium {{ background: #f59e0b; color: #111; }}
.sev.low {{ background: #10b981; color: #fff; }}
.sev.unknown {{ background: #9ca3af; color: #fff; }}
small.muted {{
    color: #666;
}}
</style>
</head>
<body>
    <h1>pymlsec report</h1>
    <small class="muted">Generated: {escape(now)}</small>

    <div class="summary">
        <div class="card">
            <div class="label">Packages</div>
            <div class="value">{s["packages"]}</div>
        </div>
        <div class="card">
            <div class="label">Vulnerabilities</div>
            <div class="value">{s["vulnerabilities"]}</div>
        </div>
        <div class="card">
            <div class="label">Max severity</div>
            <div class="value">{escape(str(s["max_severity"]))}</div>
        </div>
        <div class="card">
            <div class="label">Max CVSS</div>
            <div class="value">{escape(str(s["max_cvss"]))}</div>
        </div>
        <div class="card">
            <div class="label">Unknown licenses</div>
            <div class="value">{s["licenses_unknown"]}</div>
        </div>
        <div class="card">
            <div class="label">High-risk licenses</div>
            <div class="value">{s["licenses_high_risk"]}</div>
        </div>
    </div>

    {meta_html}

    <h2>Vulnerabilities</h2>
    <table>
        <tr>
            <th>Package</th>
            <th>Version</th>
            <th>Severity</th>
            <th>CVSS</th>
            <th>Sources</th>
            <th>IDs</th>
            <th>Summary</th>
        </tr>
        {''.join(vuln_rows) if vuln_rows else '<tr><td colspan="7">No vulnerabilities found</td></tr>'}
    </table>

    <h2>Licenses</h2>
    <table>
        <tr>
            <th>Package</th>
            <th>Version</th>
            <th>SPDX</th>
            <th>Risk</th>
            <th>Source</th>
        </tr>
        {''.join(license_rows) if license_rows else '<tr><td colspan="5">No license data</td></tr>'}
    </table>
</body>
</html>
"""
