"""Orchestrate all scan stages."""

from . import files, network, processes, startup


def run(sig, whitelist, include_files=True):
    findings = []
    findings.extend(startup.scan(sig, whitelist))
    findings.extend(processes.scan(sig, whitelist))
    findings.extend(network.scan(sig, whitelist))
    if include_files:
        findings.extend(files.scan(sig, whitelist))
    return findings
