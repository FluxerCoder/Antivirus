"""Walk common malware drop zones and report suspicious files by path."""

import os
import time

BIN_EXTS = {
    ".exe", ".scr", ".com", ".pif", ".cpl",
}
SCRIPT_EXTS = {
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".reg",
}
EXEC_EXTS = BIN_EXTS | SCRIPT_EXTS | {".msi", ".jar"}

# Extensions commonly used as a "decoy" before a real executable,
# e.g. invoice.pdf.exe or photo.jpg.scr
DECOY_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".bmp",
    ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar", ".7z",
    ".iso", ".img", ".csv", ".json",
}

# Non-executable file types that still shouldn't be PE binaries.
PE_NON_EXEC = {".dll", ".sys", ".ocx", ".mui"}

_SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}

MAX_DEPTH = 6
MAX_FILES_PER_ROOT = 25000


def _finding(severity, title, path, detail):
    return {
        "severity": severity,
        "category": "File",
        "title": title,
        "path": path,
        "detail": detail,
    }


def _drop_zones():
    zones = []
    temp = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp:
        zones.append(("Temp", temp))
    windir = os.environ.get("WINDIR", r"C:\Windows")
    zones.append(("Windows\\Temp", os.path.join(windir, "Temp")))
    userprofile = os.path.expanduser("~")
    zones.append(("Downloads", os.path.join(userprofile, "Downloads")))
    public = os.environ.get("PUBLIC") or r"C:\Users\Public"
    zones.append(("Public", public))
    return zones


def _is_hidden(path):
    try:
        import ctypes
        attrs = ctypes.windll.kernel32.GetFileAttributesW(path)
        if attrs == -1:
            return False
        return bool(attrs & 0x2)  # FILE_ATTRIBUTE_HIDDEN
    except Exception:
        return False


def _has_mz(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def _reasons_for(path, name_l, sig):
    reasons = []

    # 1) Name matches a known RAT / stealer signature.
    for indicator in sig.get("rat_process_names", []):
        if indicator and indicator in name_l:
            reasons.append(("Known malware name (%s)" % indicator, "high"))
            break

    base, ext = os.path.splitext(name_l)

    # 2) Double extension: real executable disguised with a document/photo ext.
    if ext in EXEC_EXTS and "." in base:
        prev = os.path.splitext(base)[1]
        if prev in DECOY_EXTS:
            reasons.append(("Double extension (%s%s)" % (prev, ext), "high"))

    # 3) Executable / script sitting in a drop zone.
    if ext in BIN_EXTS:
        reasons.append(("Executable in drop zone", "medium"))
    elif ext in SCRIPT_EXTS:
        reasons.append(("Script in drop zone", "low"))

    return reasons


def _scan_root(label, root, sig, wl_paths, skip_terms, findings, seen):
    if not os.path.isdir(root):
        return
    visited = 0
    stack = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_DEPTH:
            continue
        try:
            entries = os.scandir(current)
        except OSError:
            continue
        with entries:
            for entry in entries:
                visited += 1
                if visited > MAX_FILES_PER_ROOT:
                    return
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append((entry.path, depth + 1))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue

                path = entry.path
                key = os.path.normpath(path).lower()
                if key in seen:
                    continue
                if any(path_l in key for path_l in skip_terms):
                    continue
                if any(key.startswith(p) for p in wl_paths):
                    continue

                name_l = entry.name.lower()
                base, ext = os.path.splitext(name_l)
                reasons = _reasons_for(path, name_l, sig)

                # 4) Disguised PE: starts with "MZ" but has a document/odd extension.
                if ext not in EXEC_EXTS and ext not in PE_NON_EXEC:
                    if ext in DECOY_EXTS or ext == "":
                        if _has_mz(path):
                            reasons.append(("PE executable with '%s' extension" % (ext or "none"), "medium"))

                if not reasons:
                    continue

                if ext in BIN_EXTS and _is_hidden(path):
                    reasons.append(("Hidden file attribute set", "medium"))

                seen.add(key)
                severity = max(
                    (sev for _, sev in reasons),
                    key=lambda s: _SEVERITY_ORDER.get(s, 0),
                )
                try:
                    st = entry.stat(follow_symlinks=False)
                    size = st.st_size
                    mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))
                    meta = "Size: %s bytes\nModified: %s" % (size, mtime)
                except OSError:
                    meta = ""

                detail = "Location: %s\nReasons: %s" % (
                    label, ", ".join(r for r, _ in reasons))
                if meta:
                    detail += "\n" + meta

                findings.append(_finding(
                    severity,
                    "Suspicious file: %s" % entry.name,
                    path,
                    detail,
                ))


def scan(sig, whitelist):
    findings = []
    wl_paths = whitelist.get("paths", [])
    skip_terms = whitelist.get("file_skip_terms", [])
    seen = set()
    for label, root in _drop_zones():
        _scan_root(label, root, sig, wl_paths, skip_terms, findings, seen)
    return findings
