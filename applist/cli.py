"""Headless CLI mode for AppList."""

import argparse
import csv
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

from . import APP_NAME, APP_VERSION
from .constants import SCAN_SOURCES, parse_include_sources
from .scanner import ApplicationScanner
from .ledger import add_to_ledger, build_record, utc_stamp
from .models import SCAN_CANCELLED, Application, ScanResult
from .bundles import describe_coverage, validate_restore_bundle
from .compliance import check_requirements, describe_report, read_requirements
from .exports import (
    count_without_winget_package,
    describe_gaps,
    redact_diagnostics,
    write_txt_export,
    write_csv_export,
    write_markdown_export,
    write_json_export,
    write_winget_export,
    write_html_export,
    write_pip_requirements_export,
    write_choco_export,
    write_powershell_export,
    write_removal_script_export,
    write_restore_bundle_export,
    diff_json_snapshots,
    write_diff_report,
)


def build_cli_parser() -> argparse.ArgumentParser:
    """Build the headless CLI parser."""
    parser = argparse.ArgumentParser(
        prog="AppList.py",
        description="Scan installed Windows applications and export an inventory without launching the GUI.",
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--export",
        choices=["txt", "csv", "md", "markdown", "json", "winget", "html", "pip", "choco", "ps1", "removal", "bundle"],
        help="Export format to write.",
    )
    group.add_argument(
        "--diff",
        nargs=2,
        metavar=("OLD_JSON", "NEW_JSON"),
        help="Diff two AppList JSON snapshots and report Added/Removed/VersionChanged.",
    )
    group.add_argument(
        "--validate-bundle",
        metavar="BUNDLE_PATH",
        help="Validate a restore bundle directory or zip file.",
    )
    group.add_argument(
        "--compliance",
        metavar="REFERENCE_FILE",
        help=(
            "Check installed apps against a list of required ones: a text file with a name or ID per line, "
            "or a JSON file that can also ask for a publisher, version, source, scope or architecture. "
            "Exits with 0 when every requirement is met, 1 when one isn't, and 2 when the file can't be used."
        ),
    )

    parser.add_argument(
        "-o",
        "--output",
        help="Output file path (required for --export, optional for --diff).",
    )
    parser.add_argument(
        "--include",
        default="all",
        help=(
            f"Comma-separated sources to scan: {', '.join(SCAN_SOURCES)}. "
            "Or a group: all, desktop, debloat."
        ),
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting an existing non-empty bundle folder.",
    )
    parser.add_argument(
        "--exact-versions",
        action="store_true",
        help="Ask winget for the recorded versions instead of the newest (winget, ps1 and bundle exports).",
    )
    parser.add_argument(
        "--skip-network",
        action="store_true",
        help="Skip winget cross-reference and other network-dependent enrichment.",
    )
    parser.add_argument(
        "--skip-hashing",
        action="store_true",
        help="Skip SHA-256 executable hashing and VirusTotal URL generation.",
    )
    parser.add_argument(
        "--skip-last-used",
        action="store_true",
        help="Skip UserAssist and Prefetch last-used date enrichment.",
    )
    parser.add_argument(
        "--skip-sizes",
        action="store_true",
        help="Skip measuring how much space each program's folder takes up.",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="Redact machine names, usernames, local paths, registry keys, hashes, and URLs from exports.",
    )
    parser.add_argument(
        "--emit-diagnostics",
        metavar="DIAG_PATH",
        help="Write scan diagnostics as JSON to the given path after export.",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} v{APP_VERSION}")
    return parser


def _scan(args, include_sources: set) -> Tuple[List[Application], ScanResult]:
    """Run one scan and add it to the scan ledger, however it ends."""
    def status(message: str):
        print(message, file=sys.stderr)

    scanner = ApplicationScanner(status_callback=status)
    started, apps, problem = utc_stamp(), [], ""
    try:
        apps = scanner.scan_all(
            include_sources=include_sources,
            skip_network=args.skip_network,
            skip_hashing=args.skip_hashing,
            skip_last_used=args.skip_last_used,
            skip_sizes=args.skip_sizes,
        )
    except KeyboardInterrupt:
        problem = SCAN_CANCELLED
        raise
    except Exception as e:
        problem = f"The scan failed: {e}"
        raise
    finally:
        result = ScanResult(apps, scanner.scan_diagnostics, problem, started=started, ended=utc_stamp())
        try:
            add_to_ledger(result)
        except OSError as e:
            print(f"Warning: this scan isn't in the scan ledger: {e}", file=sys.stderr)
    return apps, result


def run_cli(argv: List[str]) -> int:
    """Run AppList in headless CLI mode."""
    parser = build_cli_parser()
    args = parser.parse_args(argv)

    # Handle validate mode
    if args.validate_bundle:
        result = validate_restore_bundle(args.validate_bundle)
        if result["errors"]:
            print("Errors:", file=sys.stderr)
            for error in result["errors"]:
                print(f"  - {error}", file=sys.stderr)
        if result["warnings"]:
            print("Warnings:", file=sys.stderr)
            for warning in result["warnings"]:
                print(f"  - {warning}", file=sys.stderr)
        if result["valid"]:
            print("Bundle is valid.")
            print(describe_coverage(result["coverage"]))
            return 0
        else:
            print("Bundle validation failed.", file=sys.stderr)
            return 1

    # Handle compliance mode
    if args.compliance:
        ref_path = Path(args.compliance).expanduser()
        try:
            requirements = read_requirements(ref_path.read_bytes(), ref_path.suffix.lower() == ".json")
        except (OSError, ValueError) as e:
            print(f"Can't use {ref_path}: {e}", file=sys.stderr)
            return 2

        try:
            include_sources = parse_include_sources(args.include)
        except ValueError as e:
            parser.error(str(e))
        apps, scan = _scan(args, include_sources)
        report = check_requirements(requirements, apps)
        report["failed_sources"] = [d.source for d in scan.diagnostics if d.status == "failed"]
        print(f"\n{describe_report(report)}")
        if report["failed_sources"]:
            print(f"\nCouldn't scan {', '.join(report['failed_sources'])}. Apps that only show up there count as missing.")
        if report["missing"] and (args.skip_network or "winget" not in include_sources):
            print("\nwinget was left out of this scan, so apps required by their winget ID count as missing.")

        if args.output:
            out = Path(args.output).expanduser()
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                with open(str(out), "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2, ensure_ascii=False)
            except OSError as e:
                print(f"Can't write {out}: {e}", file=sys.stderr)
                return 2
            print(f"\nCompliance report written to {out}")

        return 0 if report["compliant"] else 1

    # Handle diff mode
    if args.diff:
        old_path, new_path = args.diff
        try:
            diff = diff_json_snapshots(old_path, new_path, redacted=args.redact)
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"Error reading snapshots: {e}", file=sys.stderr)
            return 1

        output_path = args.output
        if output_path:
            out = Path(output_path).expanduser()
            if out.suffix.lower() == ".json":
                with open(str(out), "w", encoding="utf-8") as f:
                    json.dump(diff, f, indent=2, ensure_ascii=False)
                print(f"Diff report (JSON) written to {out}")
            else:
                write_diff_report(diff, str(out))
                print(f"Diff report written to {out}")
        else:
            print(write_diff_report(diff))

        s = diff["summary"]
        print(f"+{s['added']} added, -{s['removed']} removed, ~{s['version_changed']} version changed")
        return 0

    # Handle export mode
    if not args.output:
        parser.error("--output is required for --export mode.")

    export_format = "markdown" if args.export == "md" else args.export

    try:
        include_sources = parse_include_sources(args.include)
    except ValueError as e:
        parser.error(str(e))

    if export_format == "winget":
        include_sources.add("winget")
    elif export_format == "pip":
        include_sources.add("pip")
    elif export_format == "choco":
        include_sources.add("chocolatey")
    elif export_format == "bundle":
        include_sources.update({"winget", "pip", "chocolatey"})

    output_path = Path(args.output).expanduser()
    if output_path.parent and str(output_path.parent) not in ("", "."):
        output_path.parent.mkdir(parents=True, exist_ok=True)

    apps, scan = _scan(args, include_sources)
    diagnostics = scan.diagnostics
    reportable_diagnostics = [
        diagnostic for diagnostic in diagnostics
        if diagnostic.status in {"skipped", "warning", "failed"} or diagnostic.warnings
    ]
    if reportable_diagnostics:
        print("Scan diagnostics:", file=sys.stderr)
        for diagnostic in reportable_diagnostics:
            print(
                f"  {diagnostic.source}: {diagnostic.status}; "
                f"rows={diagnostic.row_count}; duration={diagnostic.duration_seconds:.3f}s",
                file=sys.stderr,
            )
            for warning in diagnostic.warnings:
                print(f"    Warning: {warning}", file=sys.stderr)

    writers = {
        "txt": write_txt_export,
        "csv": write_csv_export,
        "markdown": write_markdown_export,
        "json": write_json_export,
        "winget": write_winget_export,
        "html": write_html_export,
        "pip": write_pip_requirements_export,
        "choco": write_choco_export,
        "ps1": write_powershell_export,
        "removal": write_removal_script_export,
        "bundle": write_restore_bundle_export,
    }

    try:
        if export_format == "bundle":
            result = writers["bundle"](
                apps, str(output_path), diagnostics,
                overwrite=args.overwrite, redacted=args.redact, exact_versions=args.exact_versions,
            )
        elif export_format in {"winget", "ps1"}:
            result = writers[export_format](
                apps, str(output_path), diagnostics, redacted=args.redact, exact_versions=args.exact_versions,
            )
        elif export_format in {"txt", "markdown", "json", "html", "pip", "choco"}:
            result = writers[export_format](apps, str(output_path), diagnostics, redacted=args.redact)
        else:
            result = writers[export_format](apps, str(output_path), redacted=args.redact)
    except (OSError, csv.Error, TypeError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    exported_count = result if isinstance(result, int) else len(apps)
    if isinstance(result, dict):
        exported_count = result.get("application_count", len(apps))
    print(f"Exported {exported_count} applications to {output_path}")
    if export_format == "bundle":
        print(describe_coverage(result["coverage"]))
    if export_format == "winget":
        left_out = count_without_winget_package(apps, args.redact)
        if left_out:
            print(f"Left out {left_out} of {len(apps)} rows that winget has no package for.")
    gaps = describe_gaps(diagnostics, export_format)
    if gaps:
        print(f"Warning: {gaps}", file=sys.stderr)

    if args.emit_diagnostics:
        diag_path = Path(args.emit_diagnostics).expanduser()
        diag_path.parent.mkdir(parents=True, exist_ok=True)
        diagnostics_for_output = redact_diagnostics(diagnostics) if args.redact else diagnostics
        record = build_record(scan)
        diag_data = {
            "generated": datetime.now().isoformat(),
            "redacted": args.redact,
            "scan": {name: value for name, value in record.items() if name not in {"sources", "last_good"}},
            "diagnostics": [d.to_dict() for d in diagnostics_for_output],
        }
        with open(str(diag_path), "w", encoding="utf-8") as f:
            json.dump(diag_data, f, indent=2, ensure_ascii=False)
        print(f"Diagnostics written to {diag_path}")

    return 0
