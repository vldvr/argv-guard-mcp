"""SARIF 2.1.0 report renderer for GitHub Code Scanning and CI pipelines.

Built on top of json_report.build_report so deduplication, severity ordering,
reachability metadata, and review buckets stay identical across JSON and SARIF.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional

from .. import __version__
from ..static.base import Candidate
from . import json_report

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFO_URI = "https://github.com/vldvr/argv-guard-mcp"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_SEVERITY_TO_SCORE = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.5",
    "low": "3.0",
}

_RULES = {
    "positional": {
        "id": "argv-guard/cwe-88/positional",
        "name": "ArgvInjectionPositional",
        "shortDescription": {
            "text": "Argument injection via unguarded positional CLI argument (CWE-88)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value reaches a subprocess argv list as a bare "
                "positional token without an option-stopping separator ('--') or "
                "leading-dash validation. An attacker can pass a value starting "
                "with '-' to inject dangerous CLI options."
            ),
        },
        "help": {
            "text": (
                "Insert '--' before user-controlled positional arguments (when "
                "supported by the binary) or reject values starting with '-'."
            ),
            "markdown": (
                "Insert `--` before user-controlled positional arguments (when "
                "supported by the binary) or reject values whose first character is `-`."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-88", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.0",
        },
    },
    "option_value": {
        "id": "argv-guard/cwe-88/option-value",
        "name": "ArgvInjectionOptionValue",
        "shortDescription": {
            "text": "Tainted value passed to dangerous CLI option (CWE-88)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value is passed directly as the argument of a "
                "dangerous CLI option (for example, arbitrary file read/write, "
                "SSRF target, or external program execution)."
            ),
        },
        "help": {
            "text": (
                "Remove the dangerous option or strictly validate/restrict the "
                "value before passing it to the subprocess."
            ),
            "markdown": (
                "Remove the dangerous option or strictly validate and restrict "
                "the value before passing it to the subprocess."
            ),
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-88", "mcp"],
            "precision": "medium",
            "problem.severity": "warning",
            "security-severity": "6.5",
        },
    },
    "option_form": {
        "id": "argv-guard/cwe-88/option-form",
        "name": "ArgvInjectionOptionForm",
        "shortDescription": {
            "text": "Tainted value spliced into dangerous CLI option form (CWE-88)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value is interpolated directly into a "
                "dangerous CLI flag (such as '--output=<value>')."
            ),
        },
        "help": {
            "text": (
                "Do not interpolate untrusted tool parameters into dangerous CLI "
                "option flags; validate against an allowlist or remove the option."
            ),
            "markdown": (
                "Do not interpolate untrusted tool parameters into dangerous CLI "
                "option flags; validate against an allowlist or remove the option."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-88", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "7.5",
        },
    },
}


def _split_exec_site(exec_site: str) -> tuple[str, int]:
    """Split 'path/to/file.py:42' into ('path/to/file.py', 42)."""
    file_part, sep, line_part = exec_site.rpartition(":")
    if sep and line_part.isdigit():
        return file_part, max(1, int(line_part))
    return exec_site, 1


def _relative_uri(file_path: str, root: Optional[str]) -> str:
    """Normalize a file path to a relative POSIX URI suitable for SARIF."""
    p = Path(file_path)
    if root is not None:
        base = Path(root)
        if base.is_file():
            base = base.parent
        try:
            rel = p.resolve().relative_to(base.resolve())
            return rel.as_posix()
        except (ValueError, OSError):
            pass
    uri = p.as_posix()
    while uri.startswith("./"):
        uri = uri[2:]
    return uri.lstrip("/") if p.is_absolute() and root is not None else uri


def _fingerprint(uri: str, d: dict) -> str:
    parts = [
        uri,
        str(d.get("tool") or ""),
        str(d.get("param") or ""),
        str(d.get("binary") or ""),
        str(d.get("subcommand") or ""),
        str(d.get("role") or ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def _format_message(d: dict) -> str:
    sub = f" {d['subcommand']}" if d.get("subcommand") else ""
    opts = ", ".join(d.get("dangerous_options") or [])
    param = d.get("param") or "<unknown>"
    return (
        f"Argument injection ({d.get('cwe', 'CWE-88')}) in '{d['tool']}': "
        f"parameter '{param}' reaches '{d['binary']}{sub}' as {d['role']}. "
        f"Dangerous options: {opts} ({d['effect']}). "
        f"Fix: {d['suggested_fix']}"
    )


def build_sarif(candidates: list[Candidate], analyzed: int, failed: int,
                root: Optional[str] = None,
                reachable_only: bool = False) -> dict:
    """Build a SARIF 2.1.0 log dict from scan candidates."""
    report = json_report.build_report(
        candidates, analyzed, failed, root=root, reachable_only=reachable_only
    )

    results: list[dict] = []
    used_roles: set[str] = set()

    for d in report["findings"]:
        role = d.get("role", "positional")
        if role not in _RULES:
            role = "positional"
        used_roles.add(role)
        rule = _RULES[role]

        file_path, line_no = _split_exec_site(d["exec_site"])
        uri = _relative_uri(file_path, root)
        severity = d.get("severity", "medium")

        results.append({
            "ruleId": rule["id"],
            "level": _SEVERITY_TO_LEVEL.get(severity, "warning"),
            "message": {"text": _format_message(d)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line_no},
                },
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(uri, d),
            },
            "properties": {
                "security-severity": _SEVERITY_TO_SCORE.get(severity, "5.5"),
                "severity": severity,
                "confidence": d.get("confidence", "medium"),
                "effect": d.get("effect", ""),
                "binary": d.get("binary", ""),
                "subcommand": d.get("subcommand"),
                "tool": d.get("tool", ""),
                "param": d.get("param"),
                "dangerous_options": d.get("dangerous_options", []),
                "tool_reachable": d.get("tool_reachable", False),
                "is_mcp_tool": d.get("is_mcp_tool", False),
                "reach_chain": d.get("reach_chain", []),
                "review_bucket": d.get("review_bucket", "finding"),
                "suggested_fix": d.get("suggested_fix", ""),
                "cwe": d.get("cwe", "CWE-88"),
            },
        })

    # Always include all canonical rules so Code Scanning sees a stable taxonomy
    # even on clean scans with 0 findings.
    rules = [_RULES[k] for k in ("positional", "option_value", "option_form")]

    invocation: dict = {
        "executionSuccessful": failed == 0,
    }
    if failed > 0:
        invocation["toolExecutionNotifications"] = [{
            "level": "warning",
            "message": {
                "text": (
                    f"argv-guard could not fully analyze {failed}/{analyzed} "
                    f"file(s); results may be incomplete."
                ),
            },
        }]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "argv-guard",
                    "version": __version__,
                    "informationUri": INFO_URI,
                    "rules": rules,
                },
            },
            "results": results,
            "invocations": [invocation],
        }],
    }


def render(candidates: list[Candidate], analyzed: int, failed: int,
           root: Optional[str] = None, indent: Optional[int] = 2,
           reachable_only: bool = False) -> str:
    return json.dumps(
        build_sarif(candidates, analyzed, failed, root=root, reachable_only=reachable_only),
        indent=indent,
    )
