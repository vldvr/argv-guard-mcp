"""Path and package scope classification for Precision Engineering (v2.1).

Separates production MCP server code from:
  1. Example / sample / demo / tutorial directories and `*.examples.*` files
     (excluded from transport rules CWE-346 / CWE-306 by default unless
     `--include-examples` is passed).
  2. MCP SDK / library internals (`scope="sdk_library"`), where transport-level
     security (DNS rebinding protection, auth middleware) is configured by the
     downstream server application. SDK-library transport findings remain
     visible in reports at `low` severity (`note` in SARIF) and do not fail
     `--strict` CI gates by default.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

TRANSPORT_SCOPE_CWES: frozenset[str] = frozenset({"CWE-346", "CWE-306"})

_EXAMPLE_DIRS: frozenset[str] = frozenset({
    "examples",
    "example",
    "samples",
    "sample",
    "demo",
    "demos",
    "docs_src",
    "snippets",
    "tutorials",
    "conformance",
})

_EXAMPLE_FILE_RE = re.compile(
    r"(?:\.|_|-)(?:examples?|samples?|demos?)\.[a-z0-9]+$",
    re.IGNORECASE,
)

# Known MCP SDK package identifiers in project manifests.
_PY_SDK_NAMES: frozenset[str] = frozenset({"mcp", "fastmcp"})
_JS_SDK_NAMES: frozenset[str] = frozenset({
    "@modelcontextprotocol/sdk",
    "@modelcontextprotocol/server",
    "@modelcontextprotocol/middleware",
    "@modelcontextprotocol/typescript-sdk",
    "fastmcp",
})
_GO_SDK_MODULES: tuple[str, ...] = (
    "github.com/mark3labs/mcp-go",
    "github.com/modelcontextprotocol/go-sdk",
)
_RUST_SDK_NAMES: frozenset[str] = frozenset({"rmcp"})

# Path substrings that unambiguously identify MCP SDK library internals even
# when scanned as a subdirectory or vendored copy.
_SDK_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|/)fastmcp/(?:server|cli)/"),
    re.compile(r"(?:^|/)mcp/server/(?:transport_security|streamable_http|sse|fastmcp)"),
    re.compile(r"(?:^|/)packages/(?:server|server-legacy|middleware)/src/"),
)

_PY_NAME_RE = re.compile(r'^\s*name\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
_GO_MOD_RE = re.compile(r"^\s*module\s+(\S+)", re.MULTILINE)


def _norm_rel(file_path: str | Path, root: Optional[Path] = None) -> Path:
    p = Path(file_path)
    if root is not None:
        try:
            return p.resolve().relative_to(root.resolve())
        except (OSError, ValueError):
            pass
    return p


def is_example_path(file_path: str | Path, root: Optional[Path] = None) -> bool:
    """Return True if `file_path` sits in an examples/samples/demo tree or is an example file."""
    rel = _norm_rel(file_path, root)
    parts_lower = [part.lower() for part in rel.parts[:-1]]
    if any(part in _EXAMPLE_DIRS for part in parts_lower):
        return True
    if _EXAMPLE_FILE_RE.search(rel.name):
        return True
    return False


def detect_root_is_sdk(root: Path) -> bool:
    """Inspect project manifests in `root` to detect if the scanned repo is an MCP SDK library."""
    if not root.is_dir():
        return False

    # Python: pyproject.toml
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            text = pyproject.read_text(encoding="utf-8", errors="ignore")[:8192]
            m = _PY_NAME_RE.search(text)
            if m and m.group(1).strip().lower() in _PY_SDK_NAMES:
                return True
        except OSError:
            pass

    # TypeScript / JavaScript: package.json
    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            name = str(data.get("name", "")).strip().lower()
            if name in _JS_SDK_NAMES:
                return True
            # Monorepo root of typescript-sdk (private root with @modelcontextprotocol workspaces)
            repo = data.get("repository", "")
            repo_url = repo.get("url", "") if isinstance(repo, dict) else str(repo)
            if "modelcontextprotocol/typescript-sdk" in repo_url.lower():
                return True
        except (OSError, json.JSONDecodeError, AttributeError):
            pass

    # Go: go.mod
    go_mod = root / "go.mod"
    if go_mod.is_file():
        try:
            text = go_mod.read_text(encoding="utf-8", errors="ignore")[:4096]
            m = _GO_MOD_RE.search(text)
            if m:
                mod_path = m.group(1).strip().lower()
                if any(mod_path == sdk or mod_path.startswith(sdk + "/") for sdk in _GO_SDK_MODULES):
                    return True
        except OSError:
            pass

    # Rust: Cargo.toml
    cargo = root / "Cargo.toml"
    if cargo.is_file():
        try:
            text = cargo.read_text(encoding="utf-8", errors="ignore")[:8192]
            m = _PY_NAME_RE.search(text)
            if m and m.group(1).strip().lower() in _RUST_SDK_NAMES:
                return True
        except OSError:
            pass

    return False


def classify_scope(
    file_path: str | Path,
    root: Optional[Path] = None,
    *,
    root_is_sdk: bool = False,
    cwe: Optional[str] = None,
) -> str:
    """Classify a candidate's scope as 'sdk_library' or 'server'.

    Only transport rules (CWE-346, CWE-306) are downgraded to 'sdk_library',
    since SDK transport helpers delegate Origin/auth configuration to callers.
    """
    if cwe is not None and cwe not in TRANSPORT_SCOPE_CWES:
        return "server"
    if root_is_sdk:
        return "sdk_library"
    rel_posix = _norm_rel(file_path, root).as_posix()
    full_posix = Path(file_path).as_posix()
    for pat in _SDK_PATH_PATTERNS:
        if pat.search(rel_posix) or pat.search(full_posix):
            return "sdk_library"
    return "server"
