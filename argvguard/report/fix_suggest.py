"""v3.2: Deterministic patch suggestion engine (`--suggest-fix`, `--apply-fix`, SARIF 2.1.0 `fixes`).

Generates syntax-safe, verifiable patches for Python, TypeScript/JavaScript, and Go
across the primary MCP vulnerability classes:
  - CWE-88 (`positional`): insert `"--"` end-of-options separator (when supported by
    the KB binary) and/or leading-dash guard (`startswith("-")` / `startsWith("-")` /
    `param[0] == '-'`).
  - CWE-22 (`path_arg`): `filter="data"` for Python `tarfile.extractall(...)`, or
    base-directory confinement guard (`Path(...).resolve().is_relative_to(...)` /
    `path.resolve(...).startsWith(...)` / `filepath.Clean` + `strings.HasPrefix`).
  - CWE-346 (`origin_policy`): Origin/Host allowlist validation guard for HTTP/SSE
    MCP transports.
  - CWE-89 (`sql_query`): database-enforced `READ ONLY` transaction/session guard for
    weak regex-only `read_only` checks.

Zero external dependencies (stdlib only).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import difflib
from pathlib import Path
import re
from typing import Any, Optional

from .. import kb

_PY_EXT = {".py"}
_TS_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_GO_EXT = {".go"}


@dataclass
class TextEdit:
    """Line-based replacement (1-based inclusive start_line..end_line)."""
    file_path: str
    start_line: int
    end_line: int
    original_lines: list[str]
    replacement_lines: list[str]

    def to_sarif_replacement(self) -> dict[str, Any]:
        last_orig = self.original_lines[-1] if self.original_lines else ""
        # SARIF 2.1.0 region uses 1-based lines & columns; endColumn is exclusive
        # (len + 1 covers the whole line without the trailing newline).
        return {
            "deletedRegion": {
                "startLine": self.start_line,
                "startColumn": 1,
                "endLine": self.end_line,
                "endColumn": len(last_orig) + 1,
            },
            "insertedContent": {
                "text": "\n".join(self.replacement_lines),
            },
        }


@dataclass
class SuggestedFix:
    exec_site: str
    cwe: str
    role: str
    file_path: str
    line: int
    description: str
    edits: list[TextEdit] = field(default_factory=list)
    unified_diff: str = ""
    auto_applicable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "exec_site": self.exec_site,
            "cwe": self.cwe,
            "role": self.role,
            "file_path": self.file_path,
            "line": self.line,
            "description": self.description,
            "auto_applicable": self.auto_applicable,
            "unified_diff": self.unified_diff,
            "edits": [asdict(e) for e in self.edits],
        }


def _split_exec_site(exec_site: str) -> tuple[str, int]:
    if ":" not in exec_site:
        return exec_site, 1
    path_part, _, line_part = exec_site.rpartition(":")
    try:
        return path_part, max(1, int(line_part))
    except ValueError:
        return exec_site, 1


def _detect_lang(file_path: str) -> Optional[str]:
    ext = Path(file_path).suffix.lower()
    if ext in _PY_EXT:
        return "python"
    if ext in _TS_EXT:
        return "tsjs"
    if ext in _GO_EXT:
        return "go"
    return None


def _leading_indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _make_diff(file_path: str, orig_lines: list[str], edits: list[TextEdit]) -> str:
    new_lines = list(orig_lines)
    for ed in sorted(edits, key=lambda e: e.start_line, reverse=True):
        s_idx = ed.start_line - 1
        e_idx = ed.end_line
        new_lines[s_idx:e_idx] = ed.replacement_lines
    diff = difflib.unified_diff(
        orig_lines,
        new_lines,
        fromfile=f"a/{Path(file_path).name}",
        tofile=f"b/{Path(file_path).name}",
        lineterm="",
        n=2,
    )
    return "\n".join(diff)


def _insert_end_of_options_on_line(line: str, param: str, sep_tok: str = "--") -> Optional[str]:
    """If `param` appears as an argument token on `line` without a preceding separator, insert `"{sep_tok}", `."""
    if not param or f'"{sep_tok}"' in line or f"'{sep_tok}'" in line or '"--"' in line or "'--'" in line:
        return None
    # Match `, <param>` or `[<param>` or `(<param>` followed by `,`, `]`, `)`, or whitespace
    pat = re.compile(rf"([,\[\(]\s*)({re.escape(param)})(?=\s*[,\]\)])")
    m = pat.search(line)
    if not m:
        return None
    pos = m.start(2)
    return line[:pos] + f'"{sep_tok}", ' + line[pos:]


def _suggest_cwe88(
    lang: str,
    file_path: str,
    lines: list[str],
    line_no: int,
    binary: str,
    param: Optional[str],
) -> Optional[tuple[str, list[TextEdit]]]:
    if not (1 <= line_no <= len(lines)):
        return None
    orig_line = lines[line_no - 1]
    indent = _leading_indent(orig_line)
    spec = kb.lookup(binary) if binary else None
    sep_tok = spec.separator_fix if (spec and spec.separator_fix) else None

    # Strategy 1: If binary supports an end-of-options separator (`--` / `--end-of-options`)
    # and param is directly on the sink line, insert it right before param.
    if sep_tok and param:
        patched = _insert_end_of_options_on_line(orig_line, param, sep_tok=sep_tok)
        if patched is not None and patched != orig_line:
            ed = TextEdit(
                file_path=file_path,
                start_line=line_no,
                end_line=line_no,
                original_lines=[orig_line],
                replacement_lines=[patched],
            )
            return (
                f"Insert end-of-options separator '{sep_tok}' before '{param}' for `{binary}`",
                [ed],
            )

    # Strategy 2: Insert a leading-dash guard right before the exec statement.
    if not param or not re.match(r"^[A-Za-z_][A-Za-z0-9_.]*$", param):
        return None

    if lang == "python":
        guard_lines = [
            f'{indent}if {param}.startswith("-"):',
            f'{indent}    raise ValueError("invalid argument: leading \'-\' is not allowed")',
            orig_line,
        ]
        desc = f"Reject leading '-' on '{param}' before invoking `{binary}`"
    elif lang == "tsjs":
        guard_lines = [
            f'{indent}if ({param}.startsWith("-")) throw new Error("invalid argument: leading \'-\' is not allowed");',
            orig_line,
        ]
        desc = f"Reject leading '-' on '{param}' before invoking `{binary}`"
    elif lang == "go":
        guard_lines = [
            f'{indent}if len({param}) > 0 && {param}[0] == \'-\' {{ panic("invalid argument: leading \'-\' is not allowed") }}',
            orig_line,
        ]
        desc = f"Reject leading '-' on '{param}' before invoking `{binary}`"
    else:
        return None

    ed = TextEdit(
        file_path=file_path,
        start_line=line_no,
        end_line=line_no,
        original_lines=[orig_line],
        replacement_lines=guard_lines,
    )
    return desc, [ed]


def _suggest_cwe22(
    lang: str,
    file_path: str,
    lines: list[str],
    line_no: int,
    binary: str,
    param: Optional[str],
) -> Optional[tuple[str, list[TextEdit]]]:
    if not (1 <= line_no <= len(lines)):
        return None
    orig_line = lines[line_no - 1]
    indent = _leading_indent(orig_line)

    # Python tarfile.extractall(...) -> add filter="data"
    if lang == "python" and "extractall(" in orig_line and "filter=" not in orig_line:
        idx = orig_line.rfind(")")
        if idx != -1:
            inner = orig_line[orig_line.find("extractall(") + len("extractall(") : idx].strip()
            sep = ", " if inner else ""
            patched = orig_line[:idx] + f'{sep}filter="data"' + orig_line[idx:]
            ed = TextEdit(
                file_path=file_path,
                start_line=line_no,
                end_line=line_no,
                original_lines=[orig_line],
                replacement_lines=[patched],
            )
            return 'Add `filter="data"` to `tarfile.extractall()` to prevent Zip/Tar Slip (CWE-22)', [ed]

    if not param or not re.match(r"^[A-Za-z_][A-Za-z0-9_.]*$", param):
        return None

    if lang == "python":
        guard_lines = [
            f'{indent}_base_dir = Path(".").resolve()',
            f"{indent}if not Path({param}).resolve().is_relative_to(_base_dir):",
            f'{indent}    raise ValueError("path escapes allowed base directory")',
            orig_line,
        ]
        desc = f"Confine '{param}' inside allowed base directory with `Path.resolve().is_relative_to()`"
    elif lang == "tsjs":
        guard_lines = [
            f'{indent}const _baseDir = path.resolve(".");',
            f'{indent}const _resolved = path.resolve(_baseDir, {param});',
            f'{indent}if (!_resolved.startsWith(_baseDir + path.sep)) throw new Error("path escapes allowed base directory");',
            orig_line,
        ]
        desc = f"Confine '{param}' inside allowed base directory with `path.resolve` + `startsWith`"
    elif lang == "go":
        guard_lines = [
            f'{indent}_cleanPath := filepath.Clean({param})',
            f'{indent}if strings.HasPrefix(_cleanPath, "..") {{ panic("path escapes allowed base directory") }}',
            orig_line,
        ]
        desc = f"Confine '{param}' with `filepath.Clean` and traversal check"
    else:
        return None

    ed = TextEdit(
        file_path=file_path,
        start_line=line_no,
        end_line=line_no,
        original_lines=[orig_line],
        replacement_lines=guard_lines,
    )
    return desc, [ed]


def _suggest_cwe346(
    lang: str,
    file_path: str,
    lines: list[str],
    line_no: int,
) -> Optional[tuple[str, list[TextEdit]]]:
    if not (1 <= line_no <= len(lines)):
        return None
    orig_line = lines[line_no - 1]
    indent = _leading_indent(orig_line)

    if lang == "python":
        # FastMCP / Starlette transport security hint
        if "FastMCP(" in orig_line and "transport_security" not in orig_line:
            idx = orig_line.rfind(")")
            if idx != -1:
                inner = orig_line[orig_line.find("FastMCP(") + len("FastMCP(") : idx].strip()
                sep = ", " if inner else ""
                patched = (
                    orig_line[:idx]
                    + f'{sep}transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:*", "localhost:*"], allowed_origins=["http://127.0.0.1:*", "http://localhost:*"])'
                    + orig_line[idx:]
                )
                ed = TextEdit(
                    file_path=file_path,
                    start_line=line_no,
                    end_line=line_no,
                    original_lines=[orig_line],
                    replacement_lines=[patched],
                )
                return "Enable DNS rebinding protection (`TransportSecuritySettings`) on FastMCP", [ed]
        guard_lines = [
            f'{indent}# Enforce Origin/Host allowlist to mitigate DNS rebinding (CWE-346):',
            f'{indent}# ALLOWED_ORIGINS = {{"http://localhost", "http://127.0.0.1"}}',
            orig_line,
        ]
        return "Add Origin/Host allowlist validation before handling MCP HTTP requests", [
            TextEdit(file_path, line_no, line_no, [orig_line], guard_lines)
        ]

    if lang == "tsjs":
        guard_lines = [
            f'{indent}// Validate Origin header against localhost allowlist (CWE-346)',
            f'{indent}const _origin = req.headers?.origin;',
            f'{indent}if (_origin && !/^https?:\\/\\/(localhost|127\\.0\\.0\\.1)(:\\d+)?$/.test(_origin)) {{ res.status(403).end("Forbidden origin"); return; }}',
            orig_line,
        ]
        return "Validate `Origin` header against localhost allowlist (CWE-346)", [
            TextEdit(file_path, line_no, line_no, [orig_line], guard_lines)
        ]

    if lang == "go":
        guard_lines = [
            f'{indent}// Validate Origin header against localhost allowlist (CWE-346)',
            f'{indent}if _origin := r.Header.Get("Origin"); _origin != "" && _origin != "http://localhost" && _origin != "http://127.0.0.1" {{ http.Error(w, "forbidden origin", http.StatusForbidden); return }}',
            orig_line,
        ]
        return "Validate `Origin` header against localhost allowlist (CWE-346)", [
            TextEdit(file_path, line_no, line_no, [orig_line], guard_lines)
        ]

    return None


def _suggest_cwe89(
    lang: str,
    file_path: str,
    lines: list[str],
    line_no: int,
    subcommand: Optional[str],
) -> Optional[tuple[str, list[TextEdit]]]:
    if not (1 <= line_no <= len(lines)):
        return None
    orig_line = lines[line_no - 1]
    indent = _leading_indent(orig_line)

    if subcommand == "weak_readonly_guard":
        if lang == "python":
            guard_lines = [
                f'{indent}# Enforce database-level read-only transaction (CWE-89)',
                f'{indent}cursor.execute("SET TRANSACTION READ ONLY")',
                orig_line,
            ]
            return "Enforce `SET TRANSACTION READ ONLY` at the database level instead of regex-only SQL checks", [
                TextEdit(file_path, line_no, line_no, [orig_line], guard_lines)
            ]
        if lang == "tsjs":
            guard_lines = [
                f'{indent}// Enforce database-level read-only transaction (CWE-89)',
                f'{indent}await client.query("BEGIN TRANSACTION READ ONLY");',
                orig_line,
            ]
            return "Enforce `BEGIN TRANSACTION READ ONLY` at the database level", [
                TextEdit(file_path, line_no, line_no, [orig_line], guard_lines)
            ]
        if lang == "go":
            guard_lines = [
                f'{indent}// Enforce database-level read-only transaction via sql.TxOptions{{ReadOnly: true}} (CWE-89)',
                orig_line,
            ]
            return "Enforce `&sql.TxOptions{ReadOnly: true}` on the database transaction", [
                TextEdit(file_path, line_no, line_no, [orig_line], guard_lines)
            ]
    return None


def generate_fix_for_dict(d: dict[str, Any]) -> Optional[SuggestedFix]:
    """Generate a deterministic `SuggestedFix` for a normalized finding dict."""
    exec_site = str(d.get("exec_site") or "")
    file_path, line_no = _split_exec_site(exec_site)
    lang = _detect_lang(file_path)
    if lang is None:
        return None
    p = Path(file_path)
    if not p.is_file():
        return None
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    cwe = str(d.get("cwe") or "CWE-88")
    role = str(d.get("role") or "")
    binary = str(d.get("binary") or "")
    subcommand = d.get("subcommand")
    param = d.get("param")

    res: Optional[tuple[str, list[TextEdit]]] = None
    auto_applicable = True

    if cwe == "CWE-88" and role == "positional":
        res = _suggest_cwe88(lang, file_path, lines, line_no, binary, param)
    elif cwe == "CWE-22" and role == "path_arg":
        res = _suggest_cwe22(lang, file_path, lines, line_no, binary, param)
    elif cwe == "CWE-346" and role == "origin_policy":
        res = _suggest_cwe346(lang, file_path, lines, line_no)
        auto_applicable = "FastMCP(" in (lines[line_no - 1] if 1 <= line_no <= len(lines) else "")
    elif cwe == "CWE-89" and role == "sql_query":
        res = _suggest_cwe89(lang, file_path, lines, line_no, subcommand)
        auto_applicable = False

    if res is None:
        return None

    desc, edits = res
    udiff = _make_diff(file_path, lines, edits)
    return SuggestedFix(
        exec_site=exec_site,
        cwe=cwe,
        role=role,
        file_path=file_path,
        line=line_no,
        description=desc,
        edits=edits,
        unified_diff=udiff,
        auto_applicable=auto_applicable,
    )


def generate_fixes_from_findings(findings: list[Any]) -> list[SuggestedFix]:
    """Generate deduplicated `SuggestedFix` items from `Finding` objects or dicts."""
    out: list[SuggestedFix] = []
    seen: set[tuple[str, int, str]] = set()
    for f in findings:
        if isinstance(f, dict):
            d = f
        else:
            d = {
                "exec_site": f.exec_site,
                "cwe": getattr(f, "cwe", "CWE-88"),
                "role": f.role.value if hasattr(f.role, "value") else str(f.role),
                "binary": f.binary,
                "subcommand": f.subcommand,
                "param": f.source_param,
            }
        fix = generate_fix_for_dict(d)
        if fix is None:
            continue
        key = (fix.file_path, fix.line, fix.cwe)
        if key in seen:
            continue
        seen.add(key)
        out.append(fix)
    return out


def to_sarif_fix(fix: SuggestedFix, uri: str) -> dict[str, Any]:
    """Convert a `SuggestedFix` to a SARIF 2.1.0 `fix` object."""
    return {
        "description": {"text": fix.description},
        "artifactChanges": [
            {
                "artifactLocation": {"uri": uri},
                "replacements": [ed.to_sarif_replacement() for ed in fix.edits],
            }
        ],
    }


def apply_fixes(fixes: list[SuggestedFix]) -> dict[str, Any]:
    """Apply non-overlapping edits per file in reverse line order."""
    by_file: dict[str, list[TextEdit]] = {}
    skipped: list[str] = []
    for fix in fixes:
        if not fix.edits:
            continue
        for ed in fix.edits:
            by_file.setdefault(ed.file_path, []).append(ed)

    applied = 0
    files_modified: list[str] = []

    for fpath, edits in by_file.items():
        p = Path(fpath)
        if not p.is_file():
            skipped.append(f"{fpath}: file not found")
            continue
        orig_text = p.read_text(encoding="utf-8")
        trailing_nl = orig_text.endswith("\n")
        lines = orig_text.splitlines()

        # Sort bottom-up and skip overlapping line ranges
        used_lines: set[int] = set()
        file_changed = False
        for ed in sorted(edits, key=lambda e: e.start_line, reverse=True):
            span = set(range(ed.start_line, ed.end_line + 1))
            if span & used_lines:
                skipped.append(f"{fpath}:{ed.start_line}: overlapping edit skipped")
                continue
            s_idx = ed.start_line - 1
            e_idx = ed.end_line
            if s_idx < 0 or e_idx > len(lines):
                skipped.append(f"{fpath}:{ed.start_line}: line out of range")
                continue
            lines[s_idx:e_idx] = ed.replacement_lines
            used_lines |= span
            applied += 1
            file_changed = True

        if file_changed:
            out_text = "\n".join(lines) + ("\n" if trailing_nl else "")
            p.write_text(out_text, encoding="utf-8")
            files_modified.append(fpath)

    return {
        "applied": applied,
        "files_modified": files_modified,
        "skipped": skipped,
    }


def render_fixes_text(fixes: list[SuggestedFix]) -> str:
    """Render human-readable unified diff previews for `--suggest-fix`."""
    if not fixes:
        return "\nNo automated patches available for the reported findings.\n"
    parts = [f"\nSuggested fixes ({len(fixes)}):"]
    for i, fix in enumerate(fixes, start=1):
        parts.append(f"\n[{i}] {fix.cwe} at {fix.exec_site} — {fix.description}")
        if fix.unified_diff:
            parts.append(fix.unified_diff)
    return "\n".join(parts) + "\n"
