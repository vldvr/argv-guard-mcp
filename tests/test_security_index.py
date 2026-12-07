"""Tests for the Public MCP Security Index generator."""
from __future__ import annotations

import json
from pathlib import Path

from argvguard.report import security_index


def test_compute_security_grade_tiers():
    assert security_index.compute_security_grade({}) == ("A", "Low", 0)
    g_b, b_b, _ = security_index.compute_security_grade({"CWE-346": 1})
    assert g_b == "B" and b_b == "Moderate"
    g_c, _, _ = security_index.compute_security_grade({"CWE-88": 1, "CWE-22": 1})
    assert g_c == "C"
    g_f, b_f, score = security_index.compute_security_grade({"CWE-78": 3, "CWE-88": 2, "CWE-22": 2})
    assert g_f == "F" and b_f == "Critical" and score >= 80


def test_build_and_write_security_index(tmp_path: Path):
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(
        "\n".join([
            json.dumps({
                "id": "demo-clean-cs",
                "repo_url": "https://github.com/example/demo-clean-cs",
                "language": "csharp",
                "category": "cloud",
                "expected_binaries": [],
                "notes": "Clean C# MCP server",
            }),
            json.dumps({
                "id": "demo-risky-java",
                "repo_url": "https://github.com/example/demo-risky-java",
                "language": "java",
                "category": "devtools",
                "expected_binaries": ["git"],
                "notes": "Java MCP server",
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    bench = tmp_path / "bench.json"
    bench.write_text(
        json.dumps({
            "repositories": [
                {
                    "id": "demo-risky-java-abcdef1234",
                    "language": "java",
                    "category": "devtools",
                    "files_analyzed": 12,
                    "parse_failures": 0,
                    "reachable_findings": 3,
                    "cwe_counts": {"CWE-88": 2, "CWE-78": 1},
                    "elapsed_sec": 0.42,
                }
            ]
        }),
        encoding="utf-8",
    )
    out_dir = tmp_path / "site"
    payload = security_index.write_security_index(
        corpus_path=corpus,
        benchmark_json_path=bench,
        out_dir=out_dir,
    )
    assert payload["summary"]["total_cataloged"] == 2
    assert payload["summary"]["total_scanned"] == 1
    assert payload["summary"]["total_redacted"] == 1
    assert (out_dir / "data.json").is_file()
    html_text = (out_dir / "index.html").read_text(encoding="utf-8")
    assert "MCP Security Index" in html_text
    # Undisclosed server with findings MUST be anonymized by default (90-day disclosure policy)
    assert "Undisclosed MCP Server #01" in html_text
    assert "demo-risky-java-abcdef1234" not in html_text
    scanned_srv = [s for s in payload["servers"] if s["scanned"]][0]
    assert scanned_srv["redacted"] is True
    assert scanned_srv["repo_url"] == ""
    assert "demo-risky-java" not in scanned_srv["display_name"]
    assert "demo-clean-cs" in html_text

    # When explicitly disclosed, real name and URL are published
    payload_disclosed = security_index.build_index_payload(
        corpus_path=corpus,
        benchmark_json_path=bench,
        disclosed_ids={"demo-risky-java"},
    )
    disclosed_srv = [s for s in payload_disclosed["servers"] if s["scanned"]][0]
    assert disclosed_srv["redacted"] is False
    assert disclosed_srv["display_name"] == "demo-risky-java"
    assert disclosed_srv["repo_url"] == "https://github.com/example/demo-risky-java"


def test_slug_matching_respects_language(tmp_path: Path):
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(
        "\n".join([
            json.dumps({
                "id": "unity-mcp-py",
                "repo_url": "https://github.com/example/unity-mcp",
                "language": "python",
                "category": "devtools",
            }),
            json.dumps({
                "id": "unity-mcp-cs",
                "repo_url": "https://github.com/example/unity-mcp",
                "language": "csharp",
                "category": "devtools",
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    bench = tmp_path / "bench.json"
    bench.write_text(
        json.dumps({
            "repositories": [
                {
                    "id": "unity-mcp-1234567890",
                    "language": "python",
                    "category": "devtools",
                    "files_analyzed": 5,
                    "parse_failures": 0,
                    "reachable_findings": 0,
                    "cwe_counts": {},
                    "elapsed_sec": 0.1,
                }
            ]
        }),
        encoding="utf-8",
    )
    payload = security_index.build_index_payload(corpus_path=corpus, benchmark_json_path=bench)
    assert payload["summary"]["total_cataloged"] == 2
    assert payload["summary"]["by_language"]["csharp"] == 1
    assert payload["summary"]["by_language"]["python"] == 1
    ids = {s["id"] for s in payload["servers"]}
    assert "unity-mcp-cs" in ids
    assert "unity-mcp-py" not in ids


def test_verified_fixes_json_matches_live_cli_output():
    """CI drift guard: published verified-fixes.json must match live `verify-fix --strict --format json`."""
    repo_root = Path(__file__).resolve().parents[1]
    published_path = repo_root / "docs" / "security-index" / "verified-fixes.json"
    published = json.loads(published_path.read_text(encoding="utf-8"))
    live = security_index.generate_verified_fixes_from_cli(repo_root)
    assert published == live, (
        "docs/security-index/verified-fixes.json drifted from CLI output; "
        "re-run `python3 scripts/build_security_index.py`"
    )
    by_id = {row["id"]: row for row in live}
    assert by_id["VF-2026-001"]["verdict"] == "FAIL"
    assert by_id["VF-2026-001"]["exit_code"] == 1
    assert (by_id["VF-2026-001"]["before_findings"], by_id["VF-2026-001"]["after_findings"]) == (3, 1)
    assert by_id["VF-2026-002"]["verdict"] == "PASS"
    assert by_id["VF-2026-002"]["exit_code"] == 0
    assert by_id["VF-2026-003"]["verdict"] == "PASS"
    assert by_id["VF-2026-003"]["exit_code"] == 0
