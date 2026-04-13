from __future__ import annotations

import argparse
import os
from pathlib import Path

from .config import ScanConfig
from .report import write_outputs
from .scanner import run_scan


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pymlsec", description="Audit dependencies, vulnerabilities and licenses for ML model deployment")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan dependencies and produce reports")
    scan.add_argument("target", nargs="?", default=".", help="Project directory or path to requirements.txt/pyproject.toml")
    scan.add_argument("--mode", choices=["auto", "env", "requirements", "pyproject"], default="auto", help="How to collect dependencies")
    scan.add_argument("--python", dest="python_exe", default=None, help="Path to python interpreter to inspect installed packages (env mode)")
    scan.add_argument("--output", "-o", default="pymlsec-out", help="Output directory")
    scan.add_argument("--format", choices=["json", "text", "both"], default="both", help="Output format(s)")
    scan.add_argument("--sbom", action=argparse.BooleanOptionalAction, default=True, help="Generate CycloneDX SBOM")
    scan.add_argument("--offline", action="store_true", help="Offline mode: only use cached data")
    scan.add_argument("--refresh-bdu", action="store_true", help="Force refresh BDU download/index")

    scan.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN"), help="GitHub token (optional)")
    scan.add_argument("--nvd-api-key", default=os.environ.get("NVD_API_KEY"), help="NVD apiKey header (optional)")

    scan.add_argument("--fail-on-severity", choices=["low", "medium", "high", "critical"], default=None, help="Exit with code 2 if any vuln >= severity")
    scan.add_argument("--fail-on-cvss", type=float, default=None, help="Exit with code 2 if any vuln CVSS >= value")

    scan.add_argument("--license-policy", default=None, help="Path to policy .toml file (licenses/vulnerabilities)")
    scan.add_argument("--fail-on-unknown-license", action="store_true", help="Treat unknown licenses as policy violation")

    scan.add_argument("--no-pypi", action="store_true", help="Disable PyPI fallback (license metadata)")
    scan.add_argument("--bdu-ca-bundle", default=None, help="Path to CA bundle PEM for bdu.fstec.ru")
    scan.add_argument("--insecure-bdu", action="store_true", help="Disable TLS verification for BDU download (NOT recommended)")

    scan.set_defaults(func=_cmd_scan)
    return p


def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = ScanConfig(
        mode=args.mode,
        target=args.target,
        python_exe=args.python_exe,
        output_dir=args.output,
        output_format=args.format,
        generate_sbom=bool(args.sbom),
        offline=bool(args.offline),
        github_token=args.github_token,
        nvd_api_key=args.nvd_api_key,
        refresh_bdu=bool(args.refresh_bdu),
        bdu_ca_bundle=args.bdu_ca_bundle,
        insecure_bdu=bool(args.insecure_bdu),
        use_pypi_fallback=not bool(args.no_pypi),
    )

    if args.fail_on_severity:
        cfg.vuln_policy.fail_on_severity = args.fail_on_severity
    if args.fail_on_cvss is not None:
        cfg.vuln_policy.fail_on_cvss = float(args.fail_on_cvss)

    if args.fail_on_unknown_license:
        cfg.license_policy.fail_on_unknown = True

    if args.license_policy:
        cfg.apply_policy_file(Path(args.license_policy))

    result, exit_code = run_scan(cfg)
    write_outputs(result, cfg.output_dir, cfg.output_format)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))

