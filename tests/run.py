#!/usr/bin/env python3
"""Minimal zero-dependency test runner for argv-guard.

We ship no pytest dependency for the static slice, so this collects every
`test_*` function from the test modules in this directory, runs each, and
reports pass/fail. Run it from anywhere:

    python3 tests/run.py            # all modules
    python3 tests/run.py detect     # only test_detect.py

A test "passes" if it returns without raising (AssertionError or otherwise).
Exit code is non-zero if any test fails, so CI can gate on it.
"""
from __future__ import annotations

import importlib.util
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def _load_module(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str]) -> int:
    # make `import argvguard` work without installation
    sys.path.insert(0, str(ROOT))

    wanted = set(argv)
    modules = sorted(HERE.glob("test_*.py"))
    if wanted:
        modules = [m for m in modules if m.stem in wanted or m.stem.removeprefix("test_") in wanted]

    passed = failed = 0
    failures: list[tuple[str, str]] = []
    for mpath in modules:
        mod = _load_module(mpath)
        tests = sorted(
            (n for n in dir(mod) if n.startswith("test_") and callable(getattr(mod, n)))
        )
        for name in tests:
            fn = getattr(mod, name)
            label = f"{mpath.stem}::{name}"
            try:
                fn()
            except Exception:  # noqa: BLE001 - a failing test is any exception
                failed += 1
                failures.append((label, traceback.format_exc()))
                print(f"FAIL  {label}")
            else:
                passed += 1
                print(f"ok    {label}")

    print(f"\n{passed} passed, {failed} failed")
    for label, tb in failures:
        print(f"\n----- {label} -----\n{tb}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
