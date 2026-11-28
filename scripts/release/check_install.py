"""Exercise an installed CLI outside the source checkout."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[2] / "tests/fixtures"


def main(executable):
    executable = Path(executable).resolve(strict=True)
    with tempfile.TemporaryDirectory() as directory:
        for filename, expected_code in (("vuln_git_server.py", 1), ("safe_server.py", 0),
                                        ("vuln_server.ts", 1), ("safe_server.ts", 0), ("missing.py", 2)):
            result = subprocess.run([executable, "scan", FIXTURES / filename, "--strict", "--json"],
                                    cwd=directory, text=True, capture_output=True)
            if result.returncode != expected_code:
                raise RuntimeError(f"{filename}: exit {result.returncode}, expected {expected_code}\n{result.stderr}")
            if expected_code == 2:
                if "path not found" not in result.stderr:
                    raise RuntimeError(f"{filename}: unexpected error: {result.stderr}")
            else:
                report = json.loads(result.stdout)
                if not report["complete"] or report["analyzed"] != 1:
                    raise RuntimeError(f"{filename}: scan incomplete")
                tools = {f["tool"] for f in report["findings"]}
                if (expected_code == 1 and "git_clone" not in tools) or (expected_code == 0 and tools):
                    raise RuntimeError(f"{filename}: unexpected findings: {tools}")
            print(f"{filename}: exit {expected_code} OK")


if __name__ == "__main__":
    main(sys.argv[1])
