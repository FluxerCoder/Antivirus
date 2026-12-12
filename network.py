"""Inspect active network connections for known RAT ports."""

import csv
import subprocess


def _finding(severity, category, title, detail):
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
    }


def _pid_map():
    mapping = {}
    try:
        proc = subprocess.run(
            ["tasklist", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=30,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return mapping
    for parts in csv.reader(proc.stdout.splitlines()):
        if len(parts) < 2:
            continue
        mapping[parts[1]] = parts[0]
    return mapping


def _port_of(endpoint):
    if not endpoint:
        return None
    try:
        return int(endpoint.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None


def scan(sig, whitelist):
    findings = []
    rat_ports = set(int(p) for p in sig.get("rat_ports", []))
    try:
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True, text=True, timeout=30,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return findings
    pids = _pid_map()

    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        local, foreign = parts[1], parts[2]
        # For UDP there is no state column.
        if proto == "TCP":
            state = parts[3]
            pid = parts[-1]
        else:
            state = "UDP"
            pid = parts[-1]

        lport = _port_of(local)
        fport = _port_of(foreign)
        hit = None
        if lport in rat_ports and state.upper() in ("LISTENING", "ESTABLISHED", "UDP"):
            hit = lport
        elif fport in rat_ports and state.upper() == "ESTABLISHED":
            hit = fport
        if hit is None:
            continue

        name = pids.get(pid, "?")
        findings.append(_finding(
            "high", "Network (RAT port)",
            "Connection on known RAT port %s (%s)" % (hit, name),
            "Proto: %s\nLocal: %s\nForeign: %s\nState: %s\nPID: %s (%s)" % (
                proto, local, foreign, state, pid, name),
        ))

    return findings
