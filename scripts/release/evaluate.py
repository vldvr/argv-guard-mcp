"""Check local regression fixtures through the CLI; requires tsjs dependencies."""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures"

# Labels follow the source and fixture comments. Unknown binaries are outside
# the rule set and excluded from the denominator.
CASES = {
    "vuln_kubectl_server.py": {
        "flag": "kubectl_get port_forward kubectl_bool_flag_positional kubectl_logs_follow_positional",
    },
    "safe_server.py": {
        "quiet": "git_show_eoo git_clone_both_guarded kubectl_get_enum git_commit_message "
                 "git_log_count kubectl_apply_file git_checkout_allowlist",
        "excluded": "echo_unknown_binary",
    },
    "vuln_server.ts": {
        "flag": "git_clone kubectl_get git_diff kubectl_bool_positional git_global_config_clone "
                "log_only_dash denylist_includes ts_guard_after_sink ts_guard_in_outer_if "
                "ts_guard_in_nested_cb ts_sink_inside_guard",
    },
    "safe_server.ts": {
        "quiet": "git_clone kubectl_get git_commit allowlist_includes",
        "excluded": "echo",
    },
}


def main():
    errors = []
    print("| Fixture | Expected warnings found | Quiet controls | Excluded |")
    print("| --- | ---: | ---: | ---: |")
    for filename, labels in CASES.items():
        fixture = FIXTURES / filename
        source = fixture.read_text()
        pattern = r"^def (\w+)\(" if fixture.suffix == ".py" else r'^server\.(?:tool|registerTool)\("([^"]+)"'
        declared = set(re.findall(pattern, source, re.MULTILINE))
        flag, quiet, excluded = (set(labels.get(k, "").split()) for k in ("flag", "quiet", "excluded"))
        if declared != flag | quiet | excluded or flag & quiet or (flag | quiet) & excluded:
            raise ValueError(f"{filename}: fixture declarations and labels disagree")
        run = subprocess.run([sys.executable, "-m", "argvguard.cli", "scan", str(fixture), "--json"],
                             cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
        report = json.loads(run.stdout)
        if not report["complete"] or report["analyzed"] != 1:
            raise ValueError(f"{filename}: incomplete scan")
        found = {f["tool"] for f in report["findings"]}
        for name in sorted(flag - found):
            errors.append(f"{filename}: missing warning for {name}")
        for name in sorted(found - flag - excluded):
            errors.append(f"{filename}: unexpected warning for {name}")
        warnings = f"{len(flag & found)}/{len(flag)}" if flag else "—"
        controls = f"{len(quiet - found)}/{len(quiet)}" if quiet else "—"
        print(f"| {filename} | {warnings} | {controls} | {len(excluded)} |")
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
