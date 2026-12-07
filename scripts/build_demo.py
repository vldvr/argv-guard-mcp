"""Build the offline interactive walkthrough from live CLI/pipeline JSON reports.

Generates two flagship runs in `docs/demo/index.html`:
  1. `audit-workspace`: cross-server Lethal Trifecta from `scripts/demo/workspace-mcp.json`.
  2. `verify-fix`: strict 3-outcome patch verification from `tests/fixtures/verifyfix/`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from html import escape
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from argvguard.web.server import _scan_payload, _verify_payload  # noqa: E402


def _run_cli_json(args: list[str]) -> tuple[int, dict]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.run(
        [sys.executable, "-m", "argvguard.cli", *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if not proc.stdout.strip():
        raise RuntimeError(f"CLI {' '.join(args)} returned no JSON (exit {proc.returncode}): {proc.stderr}")
    return proc.returncode, json.loads(proc.stdout)


def _render_workspace_nodes(ws_report: dict) -> str:
    servers = {s["name"]: s for s in ws_report.get("servers") or []}
    chain = (ws_report.get("chains") or [{}])[0]
    ordered = [
        (chain.get("untrusted_server", "rss-reader"), "Untrusted input", "axis-untrusted"),
        (chain.get("private_server", "postgres-readonly"), "Private data", "axis-private"),
        (chain.get("egress_server", "webhook-publish"), "Outbound egress", "axis-egress"),
    ]
    chunks: list[str] = []
    for idx, (name, role_label, cls) in enumerate(ordered):
        node = servers.get(name, {})
        cmd_preview = " ".join([str(node.get("command", "")), *(str(a) for a in (node.get("args") or []))])
        grade = str(node.get("individual_grade", "B"))
        chunks.append(
            f'<div class="node">'
            f'<div class="node-top"><span class="node-name">{escape(name)}</span>'
            f'<span class="grade-chip">Solo grade {escape(grade)}</span></div>'
            f'<span class="axis-tag {cls}">{escape(role_label)}</span>'
            f'<div class="node-cmd">{escape(cmd_preview)}</div>'
            f"</div>"
        )
        if idx < len(ordered) - 1:
            chunks.append('<div class="arrow" aria-hidden="true">&rarr;</div>')
    return "".join(chunks)


def _render_mitigations(ws_report: dict) -> str:
    items: list[str] = []
    for m in ws_report.get("mitigations") or []:
        prio = str(m.get("priority", "medium")).lower()
        pcls = "prio-high" if prio == "high" else "prio-medium"
        items.append(
            f'<li><span class="prio {pcls}">{escape(prio)}</span>'
            f'<span>{escape(str(m.get("action", "")))}</span></li>'
        )
    return "".join(items)


def main() -> None:
    os.chdir(ROOT)
    fixture = Path("tests/fixtures/verifyfix")
    ws_config = Path("scripts/demo/workspace-mcp.json")
    output = ROOT / "docs/demo"
    output.mkdir(parents=True, exist_ok=True)

    # Run 1: audit-workspace --strict --format json
    ws_exit, ws_report = _run_cli_json(
        ["audit-workspace", "--config", str(ws_config), "--strict", "--format", "json"]
    )
    ws_summary = ws_report.get("summary") or {}
    primary_chain = (ws_report.get("chains") or [{}])[0].get("summary", "")

    # Run 2: verify-fix --strict --format json + scan payloads
    before, after = (fixture / state for state in ("before", "after"))
    scans = {label: _scan_payload(str(path)) for label, path in (("before", before), ("after", after))}
    comparison = _verify_payload(str(before), str(after))
    vf_exit, vf_cli_report = _run_cli_json(
        ["verify-fix", str(before), str(after), "--strict", "--format", "json"]
    )
    if not all(scan["complete"] for scan in scans.values()) or comparison["bfail"] or comparison["afail"]:
        raise RuntimeError("Incomplete analysis. Install the TS extractor with npm ci --prefix tsjs.")

    finding = next(f for f in scans["before"]["findings"] if f["tool"] == "get_fixed")
    fixed = next(f for f in comparison["fixed"] if f["key"]["tool"] == "get_fixed")
    file, line = finding["exec_site"].rsplit(":", 1)
    before_lines = (before / file).read_text().splitlines()
    after_lines = (after / file).read_text().splitlines()
    new_line = next(i for i, s in enumerate(after_lines) if 'server.tool("get_fixed"' in s) + 2
    if "execFileSyncSafe" not in after_lines[new_line - 1]:
        raise ValueError("Review the case after a change to its handler.")

    rows = []
    meanings = {
        "fixed": ("dot-fixed", "The guard covers all KB-listed options in the kubectl rule."),
        "remaining": ("dot-remaining", "The original argument still reaches kubectl without a guard."),
        "vanished": ("dot-vanished", "The call disappeared from the handler; safety is unverified under --strict."),
    }
    for status, (dot_cls, meaning) in meanings.items():
        for item in comparison[status]:
            rows.append(
                f'<tr><td class="handler">{escape(item["key"]["tool"])}</td>'
                f'<td><span class="dot {dot_cls}"></span>{status.title()}</td>'
                f"<td>{escape(meaning)}</td></tr>"
            )

    for label, directory in (("before", before), ("after", after)):
        (output / f"{label}-handlers.txt").write_bytes((directory / file).read_bytes())

    vf_summary = vf_cli_report.get("summary") or {}
    page = Template((ROOT / "scripts/demo/walkthrough.html").read_text(encoding="utf-8")).substitute(
        ws_grade=escape(str(ws_summary.get("grade", "F"))),
        ws_score=escape(str(ws_summary.get("score", 0))),
        ws_chain_count=escape(str(ws_summary.get("chain_count", 0))),
        ws_single_trifecta=escape(str(ws_summary.get("single_server_trifecta_count", 0))),
        ws_exit_code=escape(str(ws_exit)),
        ws_nodes=_render_workspace_nodes(ws_report),
        ws_primary_chain=escape(primary_chain),
        ws_mitigations=_render_mitigations(ws_report),
        ws_config_raw=escape(ws_config.read_text(encoding="utf-8").strip()),
        site=escape(finding["exec_site"]),
        original=escape(before_lines[int(line) - 1].strip()),
        path=" &rarr; ".join(escape(s) for s in finding["taint_path"]),
        changed=escape(after_lines[new_line - 1].strip()),
        after_line=new_line,
        reason=escape(fixed["reason"]),
        rows="".join(rows),
        guard=escape((after / "guard.ts").read_text(encoding="utf-8").strip()),
        before_count=vf_summary.get("before_findings", comparison["before_findings"]),
        after_count=vf_summary.get("after_findings", comparison["after_findings"]),
        vf_verdict=escape(str(vf_cli_report.get("verdict", "FAIL"))),
        vf_exit_code=escape(str(vf_exit)),
        vf_fixed_count=escape(str(vf_summary.get("fixed", 0))),
        vf_remaining_count=escape(str(vf_summary.get("remaining", 0))),
        vf_vanished_count=escape(str(vf_summary.get("vanished", 0))),
    )
    (output / "index.html").write_text(page, encoding="utf-8")
    for name, report in {**scans, "comparison": comparison, "workspace": ws_report}.items():
        (output / f"{name}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
