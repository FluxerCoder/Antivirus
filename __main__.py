"""CLI entry point: python -m rat_scanner"""

import argparse
import os
import sys

from . import report, scanner
from .config import load_signatures, load_whitelist


def _fix_console_encoding():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv=None):
    _fix_console_encoding()
    parser = argparse.ArgumentParser(
        prog="rat_scanner",
        description="Lightweight indicator-based scanner for RAT / stealer traces on Windows.",
    )
    parser.add_argument(
        "--json", metavar="PATH", default="scanner_report.json",
        help="where to write the JSON report (default: scanner_report.json)",
    )
    parser.add_argument(
        "--no-save", action="store_true",
        help="do not write the JSON report to disk",
    )
    parser.add_argument(
        "--no-files", action="store_true",
        help="skip scanning of files in Temp/Downloads/Public",
    )
    args = parser.parse_args(argv)

    sig = load_signatures()
    whitelist = load_whitelist()

    findings = scanner.run(sig, whitelist, include_files=not args.no_files)
    report.print_report(findings)

    if not args.no_save:
        out = report.save_report(findings, os.path.abspath(args.json))
        print("JSON report saved to: %s" % out)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
