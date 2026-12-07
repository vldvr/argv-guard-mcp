"""v2.2: Unified SQL/NoSQL Guard Analyzer v2 across Python, TS/JS, Go, and Rust.

Inspired by AG-2026-007 (read_only SQL classifier bypass in database MCP servers).
Detects bypassable regex / first-word `read_only` SQL guards in any of the four
supported languages:
  1. First-word prefix/regex allowlists (`^SELECT`, `^\\s*(SELECT|WITH|EXPLAIN)`,
     `.startswith("SELECT")`, `.startsWith("SELECT")`, `strings.HasPrefix(..., "SELECT")`,
     `.starts_with("SELECT")`)
  2. Keyword denylist regexes (`INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE`)

Checks for strong mitigations (real SQL AST parser or DB-level READ ONLY
transaction/connection) and reports the exact bypass vectors left open:
  - stacked queries (`;` not rejected)
  - `EXPLAIN ANALYZE` (executes DML/CTEs on PostgreSQL)
  - `PRAGMA` / `COPY TO` / `ATTACH` / `LOAD EXTENSION`
  - missing DB-level `SET TRANSACTION READ ONLY` / read-only connection mode
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Optional

from ..model import ArgvElem, ExecSite, Role, Tool
from .base import Candidate

# Strong defenses that neutralize weak regex/prefix SQL guards
_STRONG_SQL_DEFENSE_RE = re.compile(
    r"(?:"
    r"\b(?:sqlglot|sqlparse|pglast|moz_sql_parser|node-sql-parser|pgsql-ast-parser|"
    r"pg_query_go|pg-query|sqlparser::parser|vitess.*sqlparser)\b|"
    r"SET\s+TRANSACTION\s+READ\s+ONLY|"
    r"SET\s+SESSION\s+CHARACTERISTICS\s+AS\s+TRANSACTION\s+READ\s+ONLY|"
    r"BEGIN\s+READ\s+ONLY|"
    r"default_transaction_read_only|"
    r"PRAGMA\s+query_only\s*=\s*(?:ON|1|true)|"
    r"TxOptions\s*\{[^}]*ReadOnly\s*:\s*true|"
    r"SQLITE_OPEN_READ_ONLY|"
    r"mode\s*=\s*ro\b|"
    r"read_only\s*=\s*True|"
    r"readonly\s*=\s*['\"]?1"
    r")",
    re.IGNORECASE,
)

# File must look like an MCP database server / SQL query handler
_MCP_MARKER_RE = re.compile(
    r"(?:@mcp\.tool|@server\.tool|FastMCP|McpServer|server\.tool\s*\(|registerTool\s*\(|"
    r"mcp\.NewTool|AddTool\s*\(|#\[(?:rmcp::)?tool\b|tool_router|"
    r"\[McpServerTool\b|\[McpTool\b|@(?:Tool|McpTool|McpServerTool)\b)",
)
_SQL_CONTEXT_RE = re.compile(
    r"(?:\.execute\s*\(|\.executemany\s*\(|\.executescript\s*\(|\.query\s*\(|"
    r"\.Query\s*\(|\.QueryContext\s*\(|\.Exec\s*\(|\.ExecContext\s*\(|"
    r"sqlx::query|rusqlite|SqlCommand|NpgsqlCommand|ExecuteReader|executeQuery|JdbcTemplate|"
    r"SELECT\s+|read_only|readOnly|is_read_only|isReadOnly|"
    r"validate_sql|validateSql|validate_query|validateQuery)",
    re.IGNORECASE,
)

# Pattern 1: First-word regex or prefix check (`^SELECT`, `startswith("SELECT")`, etc.)
_FIRST_WORD_REGEX_RE = re.compile(
    r"""(?:"|'|/|`)"""
    r"""(?:\(\?[imsx]+\))?\^\s*(?:\\s\*)?\(?\s*(?:SELECT|WITH|SHOW|DESCRIBE|EXPLAIN)"""
    r"""[^"'/`\n]{0,80}(?:"|'|/|`)""",
    re.IGNORECASE,
)
_PREFIX_CHECK_RE = re.compile(
    r"""(?:\.(?:startswith|startsWith|StartsWith|starts_with)\s*\(\s*(?:\(\s*)?["'](?:SELECT|WITH|SHOW|EXPLAIN)\b|"""
    r"""strings\.HasPrefix\s*\([^,\n]+,\s*["'](?:SELECT|WITH|SHOW|EXPLAIN)\b)""",
    re.IGNORECASE,
)

# Pattern 2: Keyword denylist regex (`INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE`)
_WRITE_DENYLIST_RE = re.compile(
    r"""(?:"|'|/|`)[^"'/`\n]{0,40}\b(?:INSERT|UPDATE|DELETE)\b[^"'/`\n]{0,60}\|[^"'/`\n]{0,60}\b(?:DROP|ALTER|TRUNCATE|DELETE|UPDATE)\b[^"'/`\n]{0,40}(?:"|'|/|`)""",
    re.IGNORECASE,
)

# Specific bypass checks a weak classifier might or might not have
_SEMICOLON_CHECK_RE = re.compile(r"""(?:['"];['"]|;.*(?:in|contains|includes|Contains)|split\s*\(\s*['"];['"])""")
_EXPLAIN_ANALYZE_CHECK_RE = re.compile(r"EXPLAIN\s*(?:\\s\+|\s+)ANALYZE|\bANALYZE\b", re.IGNORECASE)
_DANGEROUS_OPS_CHECK_RE = re.compile(r"\b(?:COPY|ATTACH|PRAGMA|LOAD_EXTENSION|LOAD\s+EXTENSION|INSTALL)\b", re.IGNORECASE)

# Enclosing function name matchers across Python, TS/JS, Go, Rust
_FN_DEF_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def|function|func|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn)\s+"
    r"(?:\([^)]*\)\s+)?([A-Za-z_]\w*)\s*[(<]"
)


def _enclosing_fn(lines: list[str], line_idx: int) -> str:
    for i in range(line_idx, max(-1, line_idx - 60), -1):
        m = _FN_DEF_RE.match(lines[i])
        if m:
            return m.group(1)
    return "<sql_guard>"


def _find_missing_checks(window: str) -> list[str]:
    missing: list[str] = []
    if not _SEMICOLON_CHECK_RE.search(window):
        missing.append("stacked queries (';')")
    if not _EXPLAIN_ANALYZE_CHECK_RE.search(window):
        missing.append("EXPLAIN ANALYZE")
    if not _DANGEROUS_OPS_CHECK_RE.search(window):
        missing.append("PRAGMA/COPY TO/ATTACH/LOAD EXTENSION")
    missing.append("DB-level READ ONLY transaction")
    return missing


def scan_file_sql_guards(path: Path) -> list[Candidate]:
    """Detect bypassable read_only SQL classifiers in Python, TS/JS, Go, or Rust."""
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    if not _SQL_CONTEXT_RE.search(source):
        return []
    if _STRONG_SQL_DEFENSE_RE.search(source):
        return []

    is_mcp_file = bool(_MCP_MARKER_RE.search(source))
    lines = source.splitlines()
    file_str = str(path)
    out: list[Candidate] = []
    seen_lines: set[int] = set()

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue

        kind: Optional[str] = None
        if _FIRST_WORD_REGEX_RE.search(line):
            kind = "sql_readonly_first_word_regex"
        elif _PREFIX_CHECK_RE.search(line):
            kind = "sql_readonly_prefix_check"
        elif _WRITE_DENYLIST_RE.search(line):
            kind = "sql_readonly_keyword_denylist"

        if kind is None:
            continue

        line_no = idx + 1
        if line_no in seen_lines:
            continue
        seen_lines.add(line_no)

        # Inspect surrounding 25-line window for partial checks
        win_start = max(0, idx - 10)
        win_end = min(len(lines), idx + 16)
        window = "\n".join(lines[win_start:win_end])
        if _STRONG_SQL_DEFENSE_RE.search(window):
            continue

        missing = _find_missing_checks(window)
        fn_name = _enclosing_fn(lines, idx)
        detail = f"{stripped[:60]} [misses: {', '.join(missing)}]"

        tool = Tool(
            name=fn_name,
            params=["query"],
            is_mcp_tool=is_mcp_file,
            file=file_str,
            line=line_no,
            tool_reachable=is_mcp_file,
            reach_grade="resolved" if is_mcp_file else "",
        )
        out.append(Candidate(
            tool=tool,
            site=ExecSite(
                kind=kind,
                binary="sql",
                binary_dynamic=False,
                argv=[
                    ArgvElem(0, True, kind, False, None, Role.UNKNOWN, kind),
                    ArgvElem(1, False, None, True, "query", Role.SQL_QUERY, detail),
                ],
                file=file_str,
                line=line_no,
            ),
            subcommand="weak_readonly_guard",
            cwe="CWE-89",
        ))

    return out
