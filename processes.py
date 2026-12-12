"""Enumerate running processes and flag suspicious ones."""

import json
import os
import subprocess


def _finding(severity, category, title, detail):
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
    }


def _ps_json(command):
    full = "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress"
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", full],
            capture_output=True, text=True, timeout=60,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return data if isinstance(data, list) else []


def _under_any(path_l, prefixes):
    return any(path_l.startswith(p) for p in prefixes)


def scan(sig, whitelist):
    findings = []
    rat_names = [n.lower() for n in sig.get("rat_process_names", [])]
    system_names = set(n.lower() for n in sig.get("system_names", []))
    legit_dirs = [d.lower() for d in sig.get("legit_system_dirs", [])]
    suspicious_dirs = [d.lower() for d in sig.get("suspicious_dirs", [])]
    terms = [t.lower() for t in sig.get("suspicious_autorun_terms", [])]
    wl_paths = whitelist.get("paths", [])
    wl_names = set(whitelist.get("names", []))

    for proc in _ps_json(""):
        pid = proc.get("ProcessId")
        name = (proc.get("Name") or "").strip()
        path = (proc.get("ExecutablePath") or "").strip()
        cmd = (proc.get("CommandLine") or "").strip()
        if not name:
            continue
        name_l = name.lower()
        path_l = path.lower()
        cmd_l = cmd.lower()

        # 1) Known RAT / stealer process names.
        for indicator in rat_names:
            if indicator in name_l:
                findings.append(_finding(
                    "high", "Process (signature)",
                    "Known malware name: %s (PID %s)" % (name, pid),
                    "Path: %s\nCommand: %s\nMatched: %s" % (
                        path or "?", cmd or "?", indicator),
                ))
                break
        else:
            # 2) Masquerading as a system process from a wrong location.
            if name_l in system_names and path:
                if not _under_any(path_l, legit_dirs):
                    findings.append(_finding(
                        "high", "Process (masquerade)",
                        "Fake system process: %s (PID %s)" % (name, pid),
                        "Real system binaries live in C:\\Windows\\System32.\n"
                        "Path: %s\nCommand: %s" % (path, cmd or "?"),
                    ))

        # 3) Running from a suspicious directory (Temp/AppData/Public/...).
        if path and name_l not in wl_names and not _under_any(path_l, wl_paths):
            hit_dirs = [d for d in suspicious_dirs if d in path_l]
            if hit_dirs:
                findings.append(_finding(
                    "medium", "Process (location)",
                    "Runs from suspicious folder: %s (PID %s)" % (name, pid),
                    "Path: %s\nFolder: %s" % (path, hit_dirs[0].strip("\\")),
                ))

        # 4) Suspicious command-line patterns.
        if cmd:
            hits = [t for t in terms if t in cmd_l]
            if hits:
                findings.append(_finding(
                    "medium", "Process (command line)",
                    "Suspicious command line: %s (PID %s)" % (name, pid),
                    "Command: %s\nMatched: %s" % (cmd, ", ".join(sorted(set(hits)))),
                ))

    return findings
