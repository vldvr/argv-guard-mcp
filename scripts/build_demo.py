"""Build the offline walkthrough from the same reports served by the local UI."""
import json
import os
import sys
from html import escape
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from argvguard.web.server import _scan_payload, _verify_payload


def main():
    os.chdir(ROOT)
    fixture = Path("tests/fixtures/verifyfix")
    output = ROOT / "docs/demo"
    output.mkdir(parents=True, exist_ok=True)
    before, after = (fixture / state for state in ("before", "after"))
    scans = {label: _scan_payload(str(path)) for label, path in
             (("before", before), ("after", after))}
    comparison = _verify_payload(str(before), str(after))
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
    meanings = {"fixed": "The guard covers the options in the rule.",
                "remaining": "The original argument still reaches the command.",
                "vanished": "The call disappeared. Its safety is unverified."}
    for status, meaning in meanings.items():
        for item in comparison[status]:
            rows.append(f'<tr><th>{escape(item["key"]["tool"])}</th><td>{status.title()}</td><td>{meaning}</td></tr>')
    for label, directory in (("before", before), ("after", after)):
        (output / f"{label}-handlers.txt").write_bytes((directory / file).read_bytes())
    page = Template((ROOT / "scripts/demo/walkthrough.html").read_text()).substitute(
        site=escape(finding["exec_site"]), original=escape(before_lines[int(line)-1].strip()),
        path=" &rarr; ".join(escape(s) for s in finding["taint_path"]),
        changed=escape(after_lines[new_line-1].strip()), after_line=new_line,
        reason=escape(fixed["reason"]), rows="".join(rows),
        guard=escape((after / "guard.ts").read_text()),
        before_count=comparison["before_findings"], after_count=comparison["after_findings"])
    (output / "index.html").write_text(page)
    for name, report in {**scans, "comparison": comparison}.items():
        (output / f"{name}.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
