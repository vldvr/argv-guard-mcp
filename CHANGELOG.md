# Changelog

All notable changes to `argv-guard` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-06

First stable release of `argv-guard` — a multi-language, multi-CWE static security analyzer for Model Context Protocol (MCP) servers.

### Added
- **Multi-language AST backends:**
  - **Python** (`argvguard/static/python_backend.py`, `python_q3.py`, `python_reach.py`): zero-dependency `ast` analysis with FastMCP / MCP SDK decorators, Pydantic schemas, and cross-file reachability.
  - **TypeScript / JavaScript** (`tsjs/extract.js`, `tsjs/q3_extract.js`, `argvguard/static/tsjs_backend.py`): Babel AST extractor with Zod schemas, MCP SDK tool registration, and interprocedural wrapper/guard analysis.
  - **Go** (`goext/`, `argvguard/static/go_backend.py`): zero-dependency stdlib `go/parser` + `go/ast` extractor supporting `mcp-go`, official `go-sdk/mcp` typed input structs, `mcp-golang`, package-local exec wrappers, guard helpers, and reachability.
- **Multi-CWE threat detection pipeline (`argvguard/static/detect.py`):**
  - `CWE-88` (Argument Injection) backed by the CLI binary options knowledge base (`git`, `kubectl`, `docker`, `curl`, `ssh`, `helm`, `rg`, `ffmpeg`, `tar`, `scp`, `rsync`, `find`, etc.).
  - `CWE-78` (OS Command Injection), `CWE-22` (Path Traversal), `CWE-918` (SSRF with fixed-origin precision filtering), and `CWE-200` / `CWE-209` (Sensitive Data & Stack Trace Leaks at the MCP boundary).
- **Refactor-aware `verify-fix`:** compares `before` and `after` revisions to distinguish proven mitigations from incomplete fixes and vanished call sites.
- **Dynamic canary PoC harness (`argvguard/dynamic/`, `--verify-dynamic`, `verify-poc`):** isolated sandbox verification populating `Evidence.dynamic`.
- **Reporting & CI integration:**
  - SARIF 2.1.0 output (`--format sarif`) with complete rule catalog (`docs/rules.md`, `argv-guard rules`, `--version`).
  - Ready-to-use GitHub Action (`action.yml`, `docs/github-action.md`) with `cwe` filter and `verify-fix` PR mode.
  - Local Web UI (`argv-guard ui`) with multi-CWE filtering, taint-chain visualization, and diff view.
  - Content-addressed disk scan cache (`--cache-dir` / `--no-cache`, >90× warm speedup).
  - Multi-stage `Dockerfile` shipping Python + Node extractor + prebuilt static Go extractor binary.
- **Benchmarks, audit & research:**
  - 105-server multi-language corpus manifest (`benchmarks/corpus.jsonl`) and automated CI regression gate (`scripts/regression_gate.py`).
  - Real-world audit across 55 cached public MCP servers (`benchmarks/audit-q4.md`) and technical research report (`docs/research-report-2026.md`).
