"""Console and file reporting."""

import datetime
import json
import os

from .config import SEVERITY_ORDER

_COLORS = {
    "high": "\033[91m",    # bright red
    "medium": "\033[93m",  # bright yellow
    "low": "\033[90m",     # grey
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _enable_ansi():
    if os.name == "nt":
        os.system("")


def summarize(findings):
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.get("severity", "low")] = counts.get(f.get("severity", "low"), 0) + 1
    return counts


def sort_findings(findings):
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.get("severity", "low"), 0), f.get("category", "")),
    )


def print_report(findings):
    _enable_ansi()
    findings = sort_findings(findings)
    counts = summarize(findings)

    print()
    print(_BOLD + "=" * 70 + _RESET)
    print(_BOLD + " RAT Scanner - report" + _RESET)
    print(_BOLD + "=" * 70 + _RESET)
    print("High: %d   Medium: %d   Low: %d" % (counts["high"], counts["medium"], counts["low"]))
    print()

    if not findings:
        print("No indicators found.")
        return

    for f in findings:
        sev = f.get("severity", "low")
        color = _COLORS.get(sev, "")
        print("%s[%s]%s %s" % (color, sev.upper(), _RESET, f.get("title", "")))
        print("    category: %s" % f.get("category", ""))
        for line in (f.get("detail") or "").splitlines():
            print("    " + line)
        print()

    files = sorted({f["path"] for f in findings if f.get("path")})
    if files:
        print(_BOLD + "-" * 70 + _RESET)
        print(_BOLD + " Suspicious files (%d):" % len(files) + _RESET)
        for path in files:
            print("  " + path)
        print()


def save_report(findings, path):
    counts = summarize(findings)
    payload = {
        "scanned_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "summary": counts,
        "findings": sort_findings(findings),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return path
