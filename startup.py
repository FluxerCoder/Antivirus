"""Check common autostart / persistence locations."""

import csv
import io
import os
import subprocess

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows
    winreg = None


RUN_KEYS = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunServices"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
] if winreg else []


def _finding(severity, category, title, detail):
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
    }


def matches_terms(text, terms):
    low = (text or "").lower()
    return [t for t in terms if t and t in low]


def _read_run_keys(sig, findings):
    if not winreg:
        return
    terms = sig.get("suspicious_autorun_terms", [])
    for hive, subkey in RUN_KEYS:
        hive_name = "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM"
        try:
            with winreg.OpenKey(hive, subkey) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    i += 1
                    if not isinstance(value, str):
                        continue
                    hits = matches_terms(value, terms)
                    path = "%s\\%s" % (hive_name, subkey)
                    if hits:
                        findings.append(_finding(
                            "high", "Autorun (Registry)",
                            "Suspect autorun: %s" % name,
                            "Key: %s\nCommand: %s\nMatched: %s" % (
                                path, value, ", ".join(hits)),
                        ))
                    else:
                        findings.append(_finding(
                            "low", "Autorun (Registry)",
                            "Autorun entry: %s" % name,
                            "Key: %s\nCommand: %s" % (path, value),
                        ))
        except OSError:
            continue


def _startup_folders():
    folders = []
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("ProgramData")
    if appdata:
        folders.append(os.path.join(
            appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    if programdata:
        folders.append(os.path.join(
            programdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    return folders


def _read_startup_folders(sig, findings):
    terms = sig.get("suspicious_autorun_terms", [])
    for folder in _startup_folders():
        if not os.path.isdir(folder):
            continue
        try:
            entries = os.listdir(folder)
        except OSError:
            continue
        for entry in entries:
            if entry.lower() == "desktop.ini":
                continue
            full = os.path.join(folder, entry)
            hits = matches_terms(entry, terms)
            sev = "medium" if hits else "low"
            findings.append(_finding(
                sev, "Autorun (Startup folder)",
                "Startup item: %s" % entry,
                "Path: %s" % full,
            ))


def _read_scheduled_tasks(sig, findings):
    terms = sig.get("suspicious_autorun_terms", [])
    try:
        proc = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/v"],
            capture_output=True, text=True, timeout=60,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return
    if proc.returncode != 0 or not proc.stdout:
        return

    reader = csv.DictReader(io.StringIO(proc.stdout))
    for row in reader:
        # Column names vary by Windows locale; look for the relevant ones.
        name = row.get("TaskName") or row.get("Task To Run")
        task_to_run = row.get("Task To Run") or ""
        if not task_to_run:
            continue
        hits = matches_terms(task_to_run, terms)
        if hits:
            findings.append(_finding(
                "medium", "Autorun (Scheduled Task)",
                "Suspect scheduled task: %s" % (row.get("TaskName") or "?"),
                "Run: %s\nMatched: %s" % (task_to_run, ", ".join(hits)),
            ))


def scan(sig, whitelist):
    findings = []
    _read_run_keys(sig, findings)
    _read_startup_folders(sig, findings)
    _read_scheduled_tasks(sig, findings)
    return findings
