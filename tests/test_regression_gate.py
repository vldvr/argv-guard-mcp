"""Tests for Q3.5.5 corpus manifest expansion and CI regression gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import regression_gate as rg  # noqa: E402


def test_corpus_manifest_valid_and_has_100_plus_with_go():
    res = rg.check_corpus()
    assert res["ok"], f"corpus errors: {res['errors']}"
    assert res["count"] >= 100
    assert res["languages"].get("go", 0) >= 15
    assert res["languages"].get("python", 0) >= 35
    assert res["languages"].get("typescript", 0) >= 40


def test_corpus_manifest_detects_duplicate_and_bad_url(tmp_path):
    bad = tmp_path / "bad.jsonl"
    row = {
        "id": "dup-id",
        "repo_url": "http://not-github.invalid/foo",
        "language": "python",
        "category": "git",
        "expected_binaries": ["git"],
        "notes": "bad",
    }
    bad.write_text(json.dumps(row) + "\n" + json.dumps(row) + "\n", encoding="utf-8")
    res = rg.check_corpus(bad, min_entries=2, min_go_entries=0)
    assert not res["ok"]
    assert any("duplicate id" in e for e in res["errors"])
    assert any("invalid repo_url" in e for e in res["errors"])


def test_multi_cwe_accuracy_gate_passes():
    res = rg.check_accuracy(min_precision=0.95, min_recall=0.95)
    assert res["ok"], f"accuracy errors: {res['errors']}"
    assert res["precision"] == 1.0
    assert res["recall"] == 1.0
    for cwe in ("CWE-88", "CWE-78", "CWE-22", "CWE-918", "CWE-200", "CWE-209"):
        assert cwe in res["per_cwe"]
        assert res["per_cwe"][cwe]["tp"] >= 2
        assert res["per_cwe"][cwe]["fp"] == 0


def test_performance_and_cache_gate_passes():
    res = rg.check_performance(max_cold_seconds=10.0, min_cache_speedup=1.5)
    assert res["ok"], f"perf errors: {res['errors']}"
    assert res["files"] >= 15
    assert res["speedup"] >= 1.5
