"""Configuration: paths, signature and whitelist loading."""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNATURES_PATH = os.path.join(HERE, "signatures.json")
WHITELIST_PATH = os.path.join(HERE, "whitelist.json")

# Severity ordering used for scoring / sorting of the final report.
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}

DEFAULT_SIGNATURES = {
    "rat_process_names": [],
    "rat_ports": [],
    "suspicious_dirs": [],
    "system_names": [],
    "registry_patterns": [],
    "suspicious_autorun_terms": [],
}

DEFAULT_WHITELIST = {"paths": [], "names": [], "file_skip_terms": []}


def _load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return dict(default)


def load_signatures():
    data = _load_json(SIGNATURES_PATH, DEFAULT_SIGNATURES)
    merged = dict(DEFAULT_SIGNATURES)
    if isinstance(data, dict):
        merged.update(data)
    return merged


def load_whitelist():
    data = _load_json(WHITELIST_PATH, DEFAULT_WHITELIST)
    merged = dict(DEFAULT_WHITELIST)
    if isinstance(data, dict):
        merged.update(data)
    merged["paths"] = [p.lower() for p in merged.get("paths", [])]
    merged["names"] = [n.lower() for n in merged.get("names", [])]
    merged["file_skip_terms"] = [t.lower() for t in merged.get("file_skip_terms", [])]
    return merged
