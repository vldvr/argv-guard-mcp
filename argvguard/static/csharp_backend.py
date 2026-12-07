"""Zero-dependency C# / .NET static analyzer backend for MCP servers.

Parses C# source files (`.cs`) directly in Python — no external `dotnet` SDK or
Roslyn dependencies required — and emits standard `Candidate` objects into the
shared `argvguard.static.detect` pipeline.

Supports:
  - MCP tool discovery: `[McpServerTool]`, `[McpServerTool(...)]`, `[McpTool]`,
    `[McpServerToolType]` classes, `[Description("...")]` attributes, XML `///`
    doc comments, `enum` parameter constraints, and cross-file reachability.
  - CWE-88 (Argument Injection): `Process.Start`, `ProcessStartInfo` (constructor,
    object initializer, `ArgumentList.Add`, `Arguments = ...`), `--` separator,
    option-form (`$"--flag={p}"`), and option-value roles.
  - CWE-78 (OS Command Injection): shell invocation (`cmd /c`, `powershell -Command`,
    `bash -c`, `sh -c`), `UseShellExecute = true` with tainted args, and dynamic
    `Process.Start(param)` / `new ProcessStartInfo(param)`.
  - CWE-22 (Path Traversal): `File.*`, `Directory.*`, `FileStream`, `StreamReader`,
    `StreamWriter` with tainted paths (cleared by `Path.GetFullPath` + `StartsWith`).
  - CWE-918 (SSRF): `HttpClient` (`.GetAsync`, `.GetStringAsync`, `.PostAsync`,
    `.SendAsync`, etc.) with tainted URLs (filtering fixed-origin URLs and host
    allowlists).
  - CWE-89 (SQL Injection): `SqlCommand`, `NpgsqlCommand`, `SqliteCommand`,
    `MySqlCommand`, `CommandText`, `FromSqlRaw`, `ExecuteSqlRaw`, Dapper
    `QueryAsync`/`ExecuteAsync` with interpolated/concatenated SQL.
  - CWE-306 / CWE-346 / CWE-942 (HTTP/SSE Transport Security): unauthenticated
    `0.0.0.0` / `ListenAnyIP` binds, `MapMcp`/`WithHttpTransport` without
    Origin/Host validation, and permissive CORS (`AllowAnyOrigin`).
  - CWE-200 (Sensitive Data Leak): `Environment.GetEnvironmentVariables()` in tools.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Iterable, Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate, ScanResult
from . import treesitter_ext


# ---------------------------------------------------------------------------
# Lightweight C# lexical helpers (strip comments while preserving line numbers)
# ---------------------------------------------------------------------------
def _strip_comments_preserve_lines(src: str) -> str:
    """Replace // and /* */ comments with spaces while preserving newlines and strings."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Raw string literal """..."""
        if ch == '"' and src[i : i + 3] == '"""':
            j = i + 3
            while j < n and src[j] == '"':
                j += 1
            delim = src[i:j]
            k = src.find(delim, j)
            if k == -1:
                out.append(src[i:])
                break
            out.append(src[i : k + len(delim)])
            i = k + len(delim)
            continue
        # Verbatim string @"..." or $@"..." or @$"..."
        if (
            (ch == "@" and i + 1 < n and src[i + 1] == '"')
            or (src[i : i + 3] in ('$@"', '@$"'))
        ):
            q_start = src.find('"', i)
            j = q_start + 1
            while j < n:
                if src[j] == '"':
                    if j + 1 < n and src[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            i = j
            continue
        # Normal or interpolated string "..." or $"..."
        if ch == '"' or (ch == "$" and i + 1 < n and src[i + 1] == '"'):
            q_start = i + 1 if ch == "$" else i
            j = q_start + 1
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            i = j
            continue
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            if j == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (j - i))
            i = j
            continue
        # Block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            if j == -1:
                out.append("\n" * src[i:].count("\n"))
                break
            chunk = src[i : j + 2]
            out.append("".join("\n" if c == "\n" else " " for c in chunk))
            i = j + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching(src: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find matching delimiter index starting at open_idx, ignoring string/char literals."""
    depth = 0
    i = open_idx
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == '"':
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'" and i + 2 < n and src[i + 2] == "'":
            i += 3
            continue
        if ch == "'" and i + 3 < n and src[i + 1] == "\\" and src[i + 3] == "'":
            i += 4
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_top_level(expr: str, sep: str = ",") -> list[str]:
    """Split a C# argument/parameter list by top-level comma."""
    parts: list[str] = []
    buf: list[str] = []
    d_paren = d_brack = d_brace = d_angle = 0
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if expr[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if expr[j] == '"':
                    j += 1
                    break
                j += 1
            buf.append(expr[i:j])
            i = j
            continue
        if ch == "(":
            d_paren += 1
        elif ch == ")":
            d_paren = max(0, d_paren - 1)
        elif ch == "[":
            d_brack += 1
        elif ch == "]":
            d_brack = max(0, d_brack - 1)
        elif ch == "{":
            d_brace += 1
        elif ch == "}":
            d_brace = max(0, d_brace - 1)
        elif ch == "<" and d_paren == 0:
            d_angle += 1
        elif ch == ">" and d_paren == 0 and d_angle > 0:
            d_angle -= 1
        elif ch == sep and d_paren == 0 and d_brack == 0 and d_brace == 0 and d_angle == 0:
            tok = "".join(buf).strip()
            if tok:
                parts.append(tok)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, max(0, offset)) + 1


def _unquote_cs_str(expr: str) -> Optional[str]:
    """Return literal string value if expr is a plain C# string literal (not interpolated)."""
    s = expr.strip()
    if s.startswith('@"') and s.endswith('"') and len(s) >= 3:
        inner = s[2:-1]
        if '"' not in inner.replace('""', ""):
            return inner.replace('""', '"')
        return None
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        inner = s[1:-1]
        # Reject concatenated expressions like "a" + "b"
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                i += 2
                continue
            if inner[i] == '"':
                return None
            i += 1
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return None


def _base_type_name(cs_type: str) -> str:
    """Normalize C# type like `string?` or `List<string>` -> base name."""
    t = cs_type.strip().rstrip("?")
    if "<" in t:
        t = t.split("<", 1)[0].strip()
    if "." in t:
        t = t.rsplit(".", 1)[-1]
    return t


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class _EnumInfo:
    name: str
    variants: list[str] = field(default_factory=list)


@dataclass
class _ParamMeta:
    name: str
    cs_type: str
    description: str = ""
    required: bool = True
    enum_values: list[str] = field(default_factory=list)


@dataclass
class _MethodInfo:
    name: str
    tool_name: str
    is_mcp_tool: bool
    line: int
    params: list[str]
    param_meta: list[_ParamMeta]
    constrained_params: set[str]
    body: str
    body_offset: int
    description: str = ""
    annotations: dict[str, bool] = field(default_factory=dict)
    class_name: str = ""


# Framework/DI parameter types that are NOT user-controlled MCP tool arguments
_CS_DI_TYPES = {
    "CancellationToken",
    "IMcpServer",
    "McpServer",
    "ILogger",
    "IServiceProvider",
    "HttpClient",
    "IHttpClientFactory",
    "HttpContext",
    "IConfiguration",
    "IHostEnvironment",
    "DbConnection",
    "SqlConnection",
    "NpgsqlConnection",
    "SqliteConnection",
}

_CS_KEYWORDS = {
    "if", "else", "for", "foreach", "while", "do", "switch", "case", "try",
    "catch", "finally", "using", "lock", "return", "throw", "new", "typeof",
    "sizeof", "nameof", "await", "var", "class", "struct", "record", "enum",
    "interface", "namespace", "get", "set", "init", "add", "remove",
}


# ---------------------------------------------------------------------------
# Enum, Attribute, Doc, and Method extraction
# ---------------------------------------------------------------------------
_ENUM_RE = re.compile(r"\benum\s+([A-Za-z_]\w*)\s*(?::\s*[A-Za-z_]\w*\s*)?\{")


def _extract_enums(clean_src: str) -> dict[str, _EnumInfo]:
    enums: dict[str, _EnumInfo] = {}
    for m in _ENUM_RE.finditer(clean_src):
        name = m.group(1)
        b_open = m.end() - 1
        b_close = _find_matching(clean_src, b_open, "{", "}")
        if b_close == -1:
            continue
        body = clean_src[b_open + 1 : b_close]
        variants: list[str] = []
        for part in body.split(","):
            tok = part.strip()
            if not tok:
                continue
            vm = re.match(r"([A-Za-z_]\w*)", tok)
            if vm:
                variants.append(vm.group(1))
        if variants:
            enums[name] = _EnumInfo(name=name, variants=variants)
    return enums


def _extract_xml_summary(raw_src: str, attr_start_offset: int) -> str:
    """Extract preceding XML `/// <summary>...</summary>` or `///` comment text."""
    lines = raw_src[:attr_start_offset].splitlines()
    doc_lines: list[str] = []
    for ln in reversed(lines[-25:]):
        s = ln.strip()
        if s.startswith("///"):
            doc_lines.append(s[3:].strip())
        elif s == "" or s.startswith("["):
            continue
        else:
            break
    if not doc_lines:
        return ""
    doc_lines.reverse()
    joined = " ".join(doc_lines)
    sm = re.search(r"<summary>(.*?)</summary>", joined, re.DOTALL | re.IGNORECASE)
    text = sm.group(1) if sm else joined
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _parse_mcp_tool_attr(attr_block: str) -> tuple[bool, Optional[str], str, dict[str, bool]]:
    """Inspect attribute block immediately preceding a C# method.

    Returns (is_mcp_tool, explicit_tool_name, description, annotations).
    """
    is_tool = False
    explicit_name: Optional[str] = None
    description = ""
    annotations: dict[str, bool] = {}

    # Check [McpServerTool] / [McpServerTool(...)] / [McpTool(...)]
    tm = re.search(r"\[\s*(?:McpServerTool|McpTool)\b([^\]]*)\]", attr_block)
    if tm:
        is_tool = True
        args_str = tm.group(1)
        nm = re.search(r'\bName\s*=\s*"([^"]+)"', args_str)
        if nm:
            explicit_name = nm.group(1)
        for cs_flag, mcp_key in (
            ("ReadOnly", "readOnlyHint"),
            ("Destructive", "destructiveHint"),
            ("Idempotent", "idempotentHint"),
            ("OpenWorld", "openWorldHint"),
        ):
            fm = re.search(rf"\b{cs_flag}\s*=\s*(true|false)\b", args_str, re.IGNORECASE)
            if fm:
                annotations[mcp_key] = fm.group(1).lower() == "true"

    # Check [Description("...")]
    dm = re.search(r'\[\s*(?:System\.ComponentModel\.)?Description\s*\(\s*@?"((?:[^"\\]|\\.|"")*)"\s*\)\s*\]', attr_block)
    if dm:
        description = dm.group(1).replace('\\"', '"').replace('""', '"')

    return is_tool, explicit_name, description, annotations


_METHOD_RE = re.compile(
    r"(?:^|\n)[ \t]*"
    r"(?:(?:public|private|protected|internal|static|virtual|override|sealed|extern|unsafe|new|partial|async)\s+)+"
    r"(?:[A-Za-z_][\w<>,\.\[\]\?\s]*?)\s+"
    r"([A-Za-z_]\w*)\s*"
    r"(?:<[^>{};]+>)?\s*\(",
    re.MULTILINE,
)

_CLASS_RE = re.compile(
    r"\b(?:class|struct|record)\s+([A-Za-z_]\w*)\b"
)


def _find_enclosing_class(clean_src: str, offset: int) -> str:
    last = ""
    for m in _CLASS_RE.finditer(clean_src, 0, offset):
        last = m.group(1)
    return last


def _collect_preceding_attrs(clean_src: str, sig_start: int) -> tuple[str, int]:
    """Scan backwards from method signature to collect contiguous `[...]` attributes."""
    lines = clean_src[:sig_start].splitlines(keepends=True)
    attr_chunks: list[str] = []
    consumed = 0
    for ln in reversed(lines[-20:]):
        s = ln.strip()
        if s == "":
            consumed += len(ln)
            continue
        if s.startswith("[") or (attr_chunks and (s.endswith("]") or s.endswith(","))):
            attr_chunks.append(ln)
            consumed += len(ln)
        else:
            break
    attr_chunks.reverse()
    return "".join(attr_chunks), max(0, sig_start - consumed)


def _parse_cs_params(
    params_raw: str, enums: dict[str, _EnumInfo]
) -> tuple[list[str], list[_ParamMeta], set[str]]:
    params: list[str] = []
    meta: list[_ParamMeta] = []
    constrained: set[str] = set()

    for raw in _split_top_level(params_raw):
        p_desc = ""
        dm = re.search(
            r'\[\s*(?:System\.ComponentModel\.)?Description\s*\(\s*@?"((?:[^"\\]|\\.|"")*)"\s*\)\s*\]',
            raw,
        )
        if dm:
            p_desc = dm.group(1).replace('\\"', '"').replace('""', '"')
        # Remove attributes like `[Description("...")]` or `[FromServices]`
        cleaned = re.sub(r"\[[^\]]*\]", " ", raw).strip()
        # Check default value
        has_default = "=" in cleaned
        lhs = cleaned.split("=", 1)[0].strip()
        # Remove modifiers
        lhs = re.sub(r"\b(?:this|ref|out|in|params|scoped)\b", " ", lhs).strip()
        # Split type and param name (last token is name)
        m = re.match(r"^(.+?)\s+([A-Za-z_]\w*)$", lhs)
        if not m:
            continue
        ptype, pname = m.group(1).strip(), m.group(2).strip()
        base_t = _base_type_name(ptype)
        if base_t in _CS_DI_TYPES:
            continue
        params.append(pname)
        enum_vals: list[str] = []
        if base_t in enums:
            constrained.add(pname)
            enum_vals = list(enums[base_t].variants)
        meta.append(
            _ParamMeta(
                name=pname,
                cs_type=ptype,
                description=p_desc,
                required=not (has_default or ptype.rstrip().endswith("?")),
                enum_values=enum_vals,
            )
        )
    return params, meta, constrained


def _extract_methods(
    raw_src: str, clean_src: str, enums: dict[str, _EnumInfo]
) -> list[_MethodInfo]:
    ts_fns = treesitter_ext.extract_ast_functions("csharp", raw_src, clean_src)
    if ts_fns is not None:
        methods_ts: list[_MethodInfo] = []
        for af in ts_fns:
            if af.name in _CS_KEYWORDS:
                continue
            attr_block = "\n".join(af.attrs)
            is_tool, explicit_name, attr_desc, annotations = _parse_mcp_tool_attr(attr_block)
            xml_desc = _extract_xml_summary(raw_src, af.attr_start)
            desc = attr_desc or xml_desc
            params, param_meta, constrained = _parse_cs_params(af.params_raw, enums)
            methods_ts.append(
                _MethodInfo(
                    name=af.name,
                    tool_name=explicit_name or af.name,
                    is_mcp_tool=is_tool,
                    line=af.line,
                    params=params,
                    param_meta=param_meta,
                    constrained_params=constrained,
                    body=af.body,
                    body_offset=af.body_offset,
                    description=desc,
                    annotations=annotations,
                    class_name=af.class_name,
                )
            )
        return methods_ts

    methods: list[_MethodInfo] = []
    seen_spans: set[int] = set()

    for m in _METHOD_RE.finditer(clean_src):
        name = m.group(1)
        if name in _CS_KEYWORDS:
            continue
        p_open = m.end() - 1
        if p_open in seen_spans:
            continue
        p_close = _find_matching(clean_src, p_open, "(", ")")
        if p_close == -1:
            continue

        # Advance past whitespace and optional generic constraints `where T : ...`
        idx = p_close + 1
        n = len(clean_src)
        while idx < n and clean_src[idx] in " \t\r\n":
            idx += 1
        while clean_src[idx : idx + 6] == "where ":
            # Skip up to '{' or '=>' or ';'
            nxt = min(
                (pos for pos in (clean_src.find("{", idx), clean_src.find("=>", idx), clean_src.find(";", idx)) if pos != -1),
                default=-1,
            )
            if nxt == -1:
                break
            idx = nxt
            break

        if idx >= n:
            continue

        # Block body `{ ... }` or expression body `=> ...;`
        if clean_src[idx] == "{":
            b_close = _find_matching(clean_src, idx, "{", "}")
            if b_close == -1:
                continue
            body = clean_src[idx + 1 : b_close]
            body_offset = idx + 1
        elif clean_src[idx : idx + 2] == "=>":
            semi = clean_src.find(";", idx + 2)
            if semi == -1:
                continue
            body = clean_src[idx + 2 : semi]
            body_offset = idx + 2
        else:
            continue

        seen_spans.add(p_open)
        sig_start = m.start()
        attr_block, attr_start = _collect_preceding_attrs(clean_src, sig_start)
        is_tool, explicit_name, attr_desc, annotations = _parse_mcp_tool_attr(attr_block)
        xml_desc = _extract_xml_summary(raw_src, attr_start)
        desc = attr_desc or xml_desc

        params_raw = clean_src[p_open + 1 : p_close]
        params, param_meta, constrained = _parse_cs_params(params_raw, enums)
        line_no = _line_of(clean_src, m.start(1))
        cls_name = _find_enclosing_class(clean_src, sig_start)

        methods.append(
            _MethodInfo(
                name=name,
                tool_name=explicit_name or name,
                is_mcp_tool=is_tool,
                line=line_no,
                params=params,
                param_meta=param_meta,
                constrained_params=constrained,
                body=body,
                body_offset=body_offset,
                description=desc,
                annotations=annotations,
                class_name=cls_name,
            )
        )
    return methods


# ---------------------------------------------------------------------------
# Intra-procedural Taint & Guards
# ---------------------------------------------------------------------------
_IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")


def _expr_taint(expr: str, taint: dict[str, str]) -> Optional[str]:
    """Return originating tool parameter name if expr references a tainted variable."""
    s = expr.strip()
    if _unquote_cs_str(s) is not None:
        return None
    # Strip plain string literals (non-interpolated) so words inside them don't match
    def _strip_plain_strings(text: str) -> str:
        res: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            if text[i] == "$" and i + 1 < n and text[i + 1] in ('"', "@"):
                # Keep interpolated expressions `{...}`
                res.append(text[i])
                i += 1
                continue
            if text[i] == '"' and (i == 0 or text[i - 1] not in ("$", "@")):
                j = i + 1
                while j < n:
                    if text[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if text[j] == '"':
                        j += 1
                        break
                    j += 1
                res.append(" ")
                i = j
                continue
            res.append(text[i])
            i += 1
        return "".join(res)

    cleaned = _strip_plain_strings(s)
    for m in _IDENT_RE.finditer(cleaned):
        ident = m.group(1)
        if ident in taint:
            return taint[ident]
    return None


def _build_taint_map(fn: _MethodInfo) -> dict[str, str]:
    taint: dict[str, str] = {p: p for p in fn.params}
    assign_re = re.compile(
        r"\b(?:var|string|Uri|FileInfo|DirectoryInfo|ProcessStartInfo|SqlCommand|object)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);"
    )
    # Two passes to handle chained locals
    for _ in range(2):
        for m in assign_re.finditer(fn.body):
            lhs, rhs = m.group(1), m.group(2)
            if lhs in taint:
                continue
            src = _expr_taint(rhs, taint)
            if src:
                taint[lhs] = src
    return taint


def _collect_guards(fn: _MethodInfo, taint: dict[str, str]) -> list[Mitigation]:
    mits: list[Mitigation] = []
    body = fn.body
    seen: set[tuple[str, str]] = set()

    def _add(kind: str, param: str, detail: str) -> None:
        key = (kind, param)
        if key not in seen:
            seen.add(key)
            mits.append(Mitigation(kind=kind, param=param, detail=detail))

    # Prefix guard: `if (p.StartsWith("-"))`
    for m in re.finditer(r'\b([A-Za-z_]\w*)\.StartsWith\s*\(\s*"(-{1,2})"', body):
        var = m.group(1)
        if var in taint:
            _add("dash_check", taint[var], f'{var}.StartsWith("{m.group(2)}")')

    # Regex guard: `Regex.IsMatch(p, ...)`
    for m in re.finditer(r"\bRegex\.IsMatch\s*\(\s*([A-Za-z_]\w*)\s*,", body):
        var = m.group(1)
        if var in taint:
            _add("regex_guard", taint[var], f"Regex.IsMatch({var}, ...)")

    # Allowlist: `Allowed.Contains(p)` or `allowed.Contains(p)`
    for m in re.finditer(r"\b[A-Za-z_]\w*\.Contains\s*\(\s*([A-Za-z_]\w*)\s*\)", body):
        var = m.group(1)
        if var in taint:
            _add("allowlist", taint[var], f".Contains({var})")

    # Enum.TryParse guard
    for m in re.finditer(r"\bEnum\.TryParse\b[^;]*\(\s*([A-Za-z_]\w*)\b", body):
        var = m.group(1)
        if var in taint:
            _add("allowlist", taint[var], f"Enum.TryParse({var})")

    return mits


# ---------------------------------------------------------------------------
# Command / Argument Injection & Shell Injection (CWE-88, CWE-78)
# ---------------------------------------------------------------------------
_SHELL_BINS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_SHELL_FLAGS = {"-c", "/c", "/C", "-Command", "-command", "-EncodedCommand"}


def _tokenize_cs_arg_expr(expr: str, taint: dict[str, str]) -> list[tuple[bool, Optional[str], bool, Optional[str], str]]:
    """Turn a C# Arguments string expression into a list of (is_literal, value, tainted, param, raw)."""
    s = expr.strip()
    lit = _unquote_cs_str(s)
    if lit is not None:
        return [(True, tok, False, None, tok) for tok in lit.split() if tok]

    # Interpolated string `$"log --oneline {branch}"` or `$@"..."`
    if (s.startswith('$"') or s.startswith('$@"') or s.startswith('@$"')) and s.endswith('"'):
        q = s.find('"')
        inner = s[q + 1 : -1]
        tokens = re.findall(r"\{[^}]+\}|[^\s]+", inner)
        out: list[tuple[bool, Optional[str], bool, Optional[str], str]] = []
        for tok in tokens:
            if "{" in tok and "}" in tok:
                # Could be `--flag={p}` or `{p}`
                src_p = _expr_taint(tok, taint)
                if src_p:
                    out.append((False, tok if tok.startswith("-") else None, True, src_p, tok))
                else:
                    out.append((True, tok, False, None, tok))
            else:
                out.append((True, tok, False, None, tok))
        return out

    # String concatenation `"log " + branch`
    if "+" in s:
        parts = _split_top_level(s, sep="+")
        out = []
        for part in parts:
            out.extend(_tokenize_cs_arg_expr(part, taint))
        return out

    # Single expression
    src_p = _expr_taint(s, taint)
    if src_p:
        return [(False, None, True, src_p, s)]
    return [(False, None, False, None, s)]


def _build_argv_elems(
    binary: str,
    raw_tokens: list[tuple[bool, Optional[str], bool, Optional[str], str]],
) -> tuple[list[ArgvElem], Optional[str], Optional[int]]:
    elems: list[ArgvElem] = [
        ArgvElem(0, True, binary, False, None, Role.UNKNOWN, binary)
    ]
    subcmd: Optional[str] = None
    subcmd_idx: Optional[int] = None
    after_sep = False
    prev_opt: Optional[str] = None

    for idx, (is_lit, val, is_tainted, param, raw) in enumerate(raw_tokens, start=1):
        if is_lit and val == "--":
            after_sep = True
            prev_opt = None
            elems.append(ArgvElem(idx, True, "--", False, None, Role.UNKNOWN, raw))
            continue

        if is_tainted and param:
            if after_sep:
                role = Role.POSITIONAL
            elif val and val.startswith("-") and "=" in val:
                role = Role.OPTION_FORM
            elif prev_opt is not None:
                role = Role.OPTION_VALUE
            else:
                role = Role.POSITIONAL
            elems.append(ArgvElem(idx, False, val, True, param, role, raw[:80]))
            prev_opt = None
            continue

        if is_lit and val:
            if val.startswith("-"):
                role = Role.UNKNOWN
                prev_opt = val if "=" not in val else None
            else:
                if subcmd is None and not after_sep and prev_opt is None:
                    subcmd = val
                    subcmd_idx = idx
                    role = Role.UNKNOWN
                elif prev_opt is not None:
                    role = Role.OPTION_VALUE
                    prev_opt = None
                else:
                    role = Role.POSITIONAL
            elems.append(ArgvElem(idx, True, val, False, None, role, raw[:80]))
        else:
            role = Role.OPTION_VALUE if prev_opt is not None else Role.UNKNOWN
            prev_opt = None
            elems.append(ArgvElem(idx, False, None, False, None, role, raw[:80]))

    return elems, subcmd, subcmd_idx


def _extract_command_calls(
    fn: _MethodInfo,
    tool: Tool,
    taint: dict[str, str],
    mitigations: list[Mitigation],
    file_str: str,
    clean_src: str,
) -> list[Candidate]:
    out: list[Candidate] = []
    body = fn.body

    def _emit_exec(
        kind: str,
        bin_expr: str,
        arg_tokens: list[tuple[bool, Optional[str], bool, Optional[str], str]],
        line_no: int,
        use_shell: bool = False,
    ) -> None:
        bin_lit = _unquote_cs_str(bin_expr)
        if bin_lit is None:
            src_p = _expr_taint(bin_expr, taint)
            if src_p:
                out.append(
                    Candidate(
                        tool=tool,
                        site=ExecSite(
                            kind=kind,
                            binary=None,
                            binary_dynamic=True,
                            argv=[
                                ArgvElem(0, False, None, True, src_p, Role.SHELL_CMD, bin_expr[:80]),
                            ],
                            file=file_str,
                            line=line_no,
                        ),
                        subcommand=None,
                        mitigations=list(mitigations),
                        constrained_params=set(fn.constrained_params),
                        cwe="CWE-78",
                    )
                )
            return

        bin_name = Path(bin_lit.replace("\\", "/")).name.lower()
        bin_base = bin_name[:-4] if bin_name.endswith(".exe") else bin_name

        # Check shell execution (CWE-78)
        has_tainted_arg = any(t[2] for t in arg_tokens)
        if not has_tainted_arg:
            return

        is_shell = bin_name in _SHELL_BINS or use_shell
        if is_shell:
            first_tainted = next((t for t in arg_tokens if t[2]), None)
            if first_tainted:
                out.append(
                    Candidate(
                        tool=tool,
                        site=ExecSite(
                            kind=kind,
                            binary=bin_base,
                            binary_dynamic=False,
                            argv=[
                                ArgvElem(0, True, bin_base, False, None, Role.UNKNOWN, bin_lit),
                                ArgvElem(1, False, None, True, first_tainted[3], Role.SHELL_CMD, first_tainted[4][:80]),
                            ],
                            file=file_str,
                            line=line_no,
                        ),
                        subcommand=None,
                        mitigations=list(mitigations),
                        constrained_params=set(fn.constrained_params),
                        cwe="CWE-78",
                    )
                )
            return

        elems, subcmd, subcmd_idx = _build_argv_elems(bin_base, arg_tokens)
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind=kind,
                    binary=bin_base,
                    binary_dynamic=False,
                    argv=elems,
                    file=file_str,
                    line=line_no,
                ),
                subcommand=subcmd,
                subcommand_index=subcmd_idx,
                mitigations=list(mitigations),
                constrained_params=set(fn.constrained_params),
                cwe="CWE-88",
            )
        )

    # 1. `var psi = new ProcessStartInfo(...) { ... };` + `psi.ArgumentList.Add(...)`
    psi_vars: dict[str, tuple[str, list[tuple[bool, Optional[str], bool, Optional[str], str]], int, bool]] = {}
    for m in re.finditer(
        r"(?:\b(?:var|ProcessStartInfo)\s+([A-Za-z_]\w*)\s*=\s*)?\bnew\s+(?:System\.Diagnostics\.)?ProcessStartInfo\b",
        body,
    ):
        var_name = m.group(1)
        idx = m.end()
        while idx < len(body) and body[idx] in " \t\r\n":
            idx += 1
        bin_expr = ""
        tokens: list[tuple[bool, Optional[str], bool, Optional[str], str]] = []
        use_shell = False
        line_no = _line_of(clean_src, fn.body_offset + m.start())

        if idx < len(body) and body[idx] == "(":
            p_close = _find_matching(body, idx, "(", ")")
            if p_close != -1:
                ctor_args = _split_top_level(body[idx + 1 : p_close])
                if ctor_args:
                    bin_expr = ctor_args[0]
                if len(ctor_args) >= 2:
                    tokens.extend(_tokenize_cs_arg_expr(ctor_args[1], taint))
                idx = p_close + 1

        while idx < len(body) and body[idx] in " \t\r\n":
            idx += 1
        if idx < len(body) and body[idx] == "{":
            b_close = _find_matching(body, idx, "{", "}")
            if b_close != -1:
                init_body = body[idx + 1 : b_close]
                for prop in _split_top_level(init_body):
                    pm = re.match(r"([A-Za-z_]\w*)\s*=\s*(.+)$", prop.strip(), re.DOTALL)
                    if not pm:
                        continue
                    k, v = pm.group(1), pm.group(2).strip()
                    if k == "FileName":
                        bin_expr = v
                    elif k == "Arguments":
                        tokens.extend(_tokenize_cs_arg_expr(v, taint))
                    elif k == "UseShellExecute" and v.lower() == "true":
                        use_shell = True

        if var_name:
            psi_vars[var_name] = (bin_expr, tokens, line_no, use_shell)
        elif bin_expr:
            _emit_exec("ProcessStartInfo", bin_expr, tokens, line_no, use_shell=use_shell)

    # 2. Process.Start("git", $"log {branch}") or Process.Start(bin, args)
    for m in re.finditer(r"\bProcess\.Start\s*\(", body):
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if len(args) >= 2:
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            tokens = _tokenize_cs_arg_expr(args[1], taint)
            _emit_exec("Process.Start", args[0], tokens, line_no)
        elif len(args) == 1:
            arg0 = args[0].strip()
            if arg0 in taint and arg0 not in psi_vars:
                line_no = _line_of(clean_src, fn.body_offset + m.start())
                _emit_exec("Process.Start", arg0, [], line_no)

    # Collect subsequent `psi.ArgumentList.Add(...)` and `psi.Arguments = ...`
    for var_name, (bin_expr, tokens, line_no, use_shell) in psi_vars.items():
        # FileName assignment
        fn_m = re.search(rf"\b{re.escape(var_name)}\.FileName\s*=\s*([^;]+);", body)
        if fn_m and not bin_expr:
            bin_expr = fn_m.group(1).strip()
        # Arguments assignment
        arg_m = re.search(rf"\b{re.escape(var_name)}\.Arguments\s*=\s*([^;]+);", body)
        if arg_m:
            tokens.extend(_tokenize_cs_arg_expr(arg_m.group(1), taint))
        # UseShellExecute assignment
        if re.search(rf"\b{re.escape(var_name)}\.UseShellExecute\s*=\s*true\b", body):
            use_shell = True
        # ArgumentList.Add(...)
        for am in re.finditer(rf"\b{re.escape(var_name)}\.ArgumentList\.Add\s*\(", body):
            p_open = am.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                continue
            arg_expr = body[p_open + 1 : p_close].strip()
            lit = _unquote_cs_str(arg_expr)
            if lit is not None:
                tokens.append((True, lit, False, None, arg_expr))
            else:
                src_p = _expr_taint(arg_expr, taint)
                if src_p:
                    val = arg_expr if arg_expr.startswith('$"--') or arg_expr.startswith('"-') else None
                    tokens.append((False, val, True, src_p, arg_expr))
                else:
                    tokens.append((False, None, False, None, arg_expr))

        if bin_expr:
            _emit_exec("ProcessStartInfo", bin_expr, tokens, line_no, use_shell=use_shell)

    return out


# ---------------------------------------------------------------------------
# Other Security Sinks: CWE-22, CWE-918, CWE-89, CWE-200
# ---------------------------------------------------------------------------
_CS_FS_SINKS_RE = re.compile(
    r"\b(?:(?:System\.IO\.)?(?:File\.(?:ReadAllText|ReadAllTextAsync|ReadAllBytes|ReadAllBytesAsync|"
    r"ReadAllLines|ReadAllLinesAsync|WriteAllText|WriteAllTextAsync|WriteAllBytes|WriteAllBytesAsync|"
    r"AppendAllText|AppendAllTextAsync|Delete|Open|OpenRead|OpenWrite|Copy|Move|Create)|"
    r"Directory\.(?:GetFiles|GetDirectories|EnumerateFiles|Delete|CreateDirectory))|"
    r"new\s+(?:System\.IO\.)?(?:FileStream|StreamReader|StreamWriter))\s*\("
)

_CS_HTTP_SINKS_RE = re.compile(
    r"\b([A-Za-z_]\w*)\.(GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|"
    r"PostAsync|PutAsync|DeleteAsync|PatchAsync|SendAsync)\s*\("
)

_CS_SQL_CTOR_RE = re.compile(
    r"\b(?:new\s+(?:SqlCommand|NpgsqlCommand|MySqlCommand|SqliteCommand|OracleCommand)|"
    r"(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|QueryAsync|QueryFirstOrDefaultAsync|ExecuteAsync))\s*(?:<[^>]+>)?\s*\("
)

_FIXED_ORIGIN_CS_RE = re.compile(
    r'^\$?@?"https?://[^/{"\s]+/', re.IGNORECASE
)


def _extract_other_sinks(
    fn: _MethodInfo,
    tool: Tool,
    taint: dict[str, str],
    mitigations: list[Mitigation],
    file_str: str,
    clean_src: str,
) -> list[Candidate]:
    out: list[Candidate] = []
    body = fn.body

    # 1. CWE-22: Path Traversal
    has_path_confinement = bool(
        re.search(r"\bPath\.GetFullPath\b", body) and re.search(r"\.StartsWith\s*\(", body)
    )
    if not has_path_confinement:
        for m in _CS_FS_SINKS_RE.finditer(body):
            p_open = m.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                continue
            args = _split_top_level(body[p_open + 1 : p_close])
            if not args:
                continue
            src_p = _expr_taint(args[0], taint)
            if not src_p:
                continue
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            sink_name = m.group(0).rstrip("(").strip()
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind=sink_name,
                        binary="fs",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, sink_name, False, None, Role.UNKNOWN, sink_name),
                            ArgvElem(1, False, None, True, src_p, Role.PATH_ARG, args[0][:80]),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    mitigations=list(mitigations),
                    constrained_params=set(fn.constrained_params),
                    cwe="CWE-22",
                )
            )

    # 2. CWE-918: SSRF
    has_host_allowlist = bool(
        re.search(r"\.Host\b", body) and re.search(r"(?:\.Contains\s*\(|==|AllowedHosts)", body)
    )
    if not has_host_allowlist and ("HttpClient" in clean_src or "httpClient" in body or "_http" in body or "client" in body):
        for m in _CS_HTTP_SINKS_RE.finditer(body):
            recv, meth = m.group(1), m.group(2)
            if recv.lower() in ("cache", "dict", "map", "db", "store", "redis", "memory"):
                continue
            p_open = m.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                continue
            args = _split_top_level(body[p_open + 1 : p_close])
            if not args:
                continue
            url_arg = args[0]
            if _FIXED_ORIGIN_CS_RE.match(url_arg.strip()):
                continue
            src_p = _expr_taint(url_arg, taint)
            if not src_p:
                continue
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind=f"HttpClient.{meth}",
                        binary="http",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, f"HttpClient.{meth}", False, None, Role.UNKNOWN, f"{recv}.{meth}"),
                            ArgvElem(1, False, None, True, src_p, Role.URL_ARG, url_arg[:80]),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    mitigations=list(mitigations),
                    constrained_params=set(fn.constrained_params),
                    cwe="CWE-918",
                )
            )

    # 3. CWE-89: SQL Injection
    for m in _CS_SQL_CTOR_RE.finditer(body):
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if not args:
            continue
        q_arg = args[0]
        if _unquote_cs_str(q_arg) is not None:
            continue
        src_p = _expr_taint(q_arg, taint)
        if not src_p:
            continue
        line_no = _line_of(clean_src, fn.body_offset + m.start())
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind="sql_query",
                    binary="sql",
                    binary_dynamic=False,
                    argv=[
                        ArgvElem(0, True, "sql_query", False, None, Role.UNKNOWN, m.group(0).rstrip("(").strip()),
                        ArgvElem(1, False, None, True, src_p, Role.SQL_QUERY, q_arg[:80]),
                    ],
                    file=file_str,
                    line=line_no,
                ),
                subcommand=None,
                mitigations=list(mitigations),
                constrained_params=set(fn.constrained_params),
                cwe="CWE-89",
            )
        )

    # `cmd.CommandText = $"SELECT ... {p}";`
    for m in re.finditer(r"\.CommandText\s*=\s*([^;]+);", body):
        q_arg = m.group(1).strip()
        if _unquote_cs_str(q_arg) is not None:
            continue
        src_p = _expr_taint(q_arg, taint)
        if not src_p:
            continue
        line_no = _line_of(clean_src, fn.body_offset + m.start())
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind="SqlCommand.CommandText",
                    binary="sql",
                    binary_dynamic=False,
                    argv=[
                        ArgvElem(0, True, "SqlCommand.CommandText", False, None, Role.UNKNOWN, "CommandText"),
                        ArgvElem(1, False, None, True, src_p, Role.SQL_QUERY, q_arg[:80]),
                    ],
                    file=file_str,
                    line=line_no,
                ),
                subcommand=None,
                mitigations=list(mitigations),
                constrained_params=set(fn.constrained_params),
                cwe="CWE-89",
            )
        )

    # 4. CWE-200: Returning all env vars
    if fn.is_mcp_tool:
        for m in re.finditer(r"\bEnvironment\.GetEnvironmentVariables\s*\(\s*\)", body):
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="Environment.GetEnvironmentVariables",
                        binary="env",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "Environment.GetEnvironmentVariables", False, None, Role.UNKNOWN, m.group(0)),
                            ArgvElem(1, False, None, True, "env", Role.SECRET_LEAK, m.group(0)),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    cwe="CWE-200",
                )
            )

    return out


def _extract_transport_sinks(clean_src: str, file_str: str) -> list[Candidate]:
    """File-level ASP.NET Core / HTTP MCP transport checks (CWE-306, CWE-346, CWE-942)."""
    out: list[Candidate] = []
    has_auth = bool(
        re.search(
            r"\b(UseAuthentication|UseAuthorization|RequireAuthorization|AddJwtBearer|"
            r"Authorize|Authorization|Bearer|ValidateToken)\b",
            clean_src,
        )
    )

    # CWE-306: Unauthenticated bind on 0.0.0.0 / ListenAnyIP
    if not has_auth:
        for m in re.finditer(
            r'(?:UseUrls|Run|Listen)\s*\(\s*"(https?://(?:0\.0\.0\.0|\+|\*):\d+)"|ListenAnyIP\s*\(\s*(\d+)\s*\)',
            clean_src,
        ):
            line_no = _line_of(clean_src, m.start())
            addr = m.group(1) or f"0.0.0.0:{m.group(2)}"
            tool = Tool(name="<transport>", params=[], is_mcp_tool=True, file=file_str, line=line_no)
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="Kestrel.Listen",
                        binary="transport",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "Kestrel.Listen", False, None, Role.UNKNOWN, "Kestrel.Listen"),
                            ArgvElem(1, True, addr, True, "bind_addr", Role.TRANSPORT_BIND, m.group(0)[:80]),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    cwe="CWE-306",
                )
            )

    # CWE-346: HTTP MCP transport without Origin/Host validation
    has_origin_check = bool(
        re.search(r"\b(AllowedOrigins|WithOrigins|Origin|HostFiltering|AllowedHosts)\b", clean_src)
    )
    if not has_origin_check:
        for m in re.finditer(r"\b(?:MapMcp|WithHttpTransport)\s*\(", clean_src):
            line_no = _line_of(clean_src, m.start())
            tool = Tool(name="<transport>", params=[], is_mcp_tool=True, file=file_str, line=line_no)
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="MapMcp",
                        binary="transport",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "MapMcp", False, None, Role.UNKNOWN, m.group(0)),
                            ArgvElem(1, True, "missing_origin_check", True, "origin", Role.ORIGIN_POLICY, m.group(0)),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    cwe="CWE-346",
                )
            )

    # CWE-942: Permissive CORS (`AllowAnyOrigin()`)
    for m in re.finditer(r"\.AllowAnyOrigin\s*\(\s*\)", clean_src):
        line_no = _line_of(clean_src, m.start())
        tool = Tool(name="<transport>", params=[], is_mcp_tool=True, file=file_str, line=line_no)
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind="CorsPolicy.AllowAnyOrigin",
                    binary="cors",
                    binary_dynamic=False,
                    argv=[
                        ArgvElem(0, True, "CorsPolicy.AllowAnyOrigin", False, None, Role.UNKNOWN, "AllowAnyOrigin()"),
                        ArgvElem(1, True, "*", True, "cors_origin", Role.CORS_POLICY, "AllowAnyOrigin()"),
                    ],
                    file=file_str,
                    line=line_no,
                ),
                subcommand=None,
                cwe="CWE-942",
            )
        )

    return out


# ---------------------------------------------------------------------------
# Cross-file Reachability (BFS from [McpServerTool] methods)
# ---------------------------------------------------------------------------
def _compute_cs_reachability(
    parsed_files: list[tuple[Path, str, list[_MethodInfo]]],
) -> dict[tuple[Path, str, int], tuple[bool, str, list[str]]]:
    nodes: dict[tuple[Path, str, int], _MethodInfo] = {}
    by_file_fn: dict[tuple[Path, str], list[tuple[Path, str, int]]] = {}
    by_cls_fn: dict[tuple[str, str], list[tuple[Path, str, int]]] = {}
    by_name: dict[str, list[tuple[Path, str, int]]] = {}

    for path, _clean_src, fns in parsed_files:
        for fn in fns:
            nid = (path, fn.name, fn.line)
            nodes[nid] = fn
            by_file_fn.setdefault((path, fn.name), []).append(nid)
            if fn.class_name:
                by_cls_fn.setdefault((fn.class_name, fn.name), []).append(nid)
            by_name.setdefault(fn.name, []).append(nid)

    edges: dict[tuple[Path, str, int], list[tuple[tuple[Path, str, int], str]]] = {}
    qual_call_re = re.compile(r"\b([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*(?:<[^>]+>)?\s*\(")
    bare_call_re = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*(?:<[^>]+>)?\s*\(")

    for path, _clean_src, fns in parsed_files:
        for fn in fns:
            src_nid = (path, fn.name, fn.line)
            out_edges: list[tuple[tuple[Path, str, int], str]] = []
            seen: set[tuple[Path, str, int]] = set()

            def _add(cands: list[tuple[Path, str, int]], grade: str) -> None:
                for c in cands:
                    if c != src_nid and c not in seen:
                        seen.add(c)
                        out_edges.append((c, grade))

            for m in qual_call_re.finditer(fn.body):
                recv, meth = m.group(1), m.group(2)
                if meth in _CS_KEYWORDS:
                    continue
                cands = by_cls_fn.get((recv, meth))
                if cands:
                    _add(cands, "resolved" if len(cands) == 1 else "ambiguous")
                elif meth in by_name:
                    cands = by_name[meth]
                    # Only resolve receiver-unknown calls when the method name is
                    # specific (<= 3 definitions repo-wide); prevents monorepo-wide
                    # reachability explosion on generic names like Run/Load/Execute.
                    if len(cands) <= 3:
                        _add(cands, "resolved" if len(cands) == 1 else "ambiguous")

            for m in bare_call_re.finditer(fn.body):
                callee = m.group(1)
                if callee in _CS_KEYWORDS:
                    continue
                same = by_file_fn.get((path, callee))
                if same:
                    _add(same, "resolved")
                    continue
                cands = by_name.get(callee)
                if cands and len(cands) == 1:
                    _add(cands, "resolved")

            edges[src_nid] = out_edges

    reach: dict[tuple[Path, str, int], tuple[bool, str, list[str]]] = {}
    q: deque[tuple[Path, str, int]] = deque()
    for nid, fn in nodes.items():
        if fn.is_mcp_tool:
            reach[nid] = (True, "resolved", [fn.tool_name])
            q.append(nid)

    while q:
        u = q.popleft()
        _, u_grade, u_chain = reach[u]
        for v, e_grade in edges.get(u, ()):
            if v in reach:
                continue
            v_fn = nodes[v]
            grade = "ambiguous" if (u_grade == "ambiguous" or e_grade == "ambiguous") else "resolved"
            reach[v] = (True, grade, u_chain + [v_fn.name])
            q.append(v)

    return reach


# ---------------------------------------------------------------------------
# Public API (mirrors rust_backend / python_backend / go_backend)
# ---------------------------------------------------------------------------
def extract_csharp_schemas_meta(path: Path) -> tuple[list[_MethodInfo], dict[str, _EnumInfo]]:
    """Return (tool_methods, enums) for prompt_poison and schema_diff."""
    raw_src = path.read_text(encoding="utf-8", errors="replace")
    clean_src = _strip_comments_preserve_lines(raw_src)
    enums = _extract_enums(clean_src)
    methods = _extract_methods(raw_src, clean_src, enums)
    return [m for m in methods if m.is_mcp_tool], enums


def _scan_parsed_cs_file(
    path: Path,
    clean_src: str,
    fns: list[_MethodInfo],
    reach: dict[tuple[Path, str, int], tuple[bool, str, list[str]]],
) -> ScanResult:
    file_str = str(path)
    candidates: list[Candidate] = []
    for fn in fns:
        nid = (path, fn.name, fn.line)
        is_reachable, r_grade, r_chain = reach.get(
            nid, (fn.is_mcp_tool, "resolved" if fn.is_mcp_tool else "", [])
        )
        tool = Tool(
            name=fn.tool_name if fn.is_mcp_tool else fn.name,
            params=list(fn.params),
            is_mcp_tool=fn.is_mcp_tool,
            file=file_str,
            line=fn.line,
            tool_reachable=is_reachable,
            reach_grade=r_grade,
            reach_chain=r_chain if not fn.is_mcp_tool else [],
        )
        taint = _build_taint_map(fn)
        mitigations = _collect_guards(fn, taint)
        candidates.extend(_extract_command_calls(fn, tool, taint, mitigations, file_str, clean_src))
        candidates.extend(_extract_other_sinks(fn, tool, taint, mitigations, file_str, clean_src))

    candidates.extend(_extract_transport_sinks(clean_src, file_str))
    return ScanResult(candidates=candidates, error=None)


def scan_file(path: Path) -> ScanResult:
    return scan_files([path])[0][1]


def scan_files(paths: Iterable[Path]) -> list[tuple[Path, ScanResult]]:
    path_list = list(paths)
    parsed: list[tuple[Path, str, list[_MethodInfo]]] = []
    errors: dict[Path, str] = {}
    by_path: dict[Path, tuple[str, list[_MethodInfo]]] = {}

    for path in path_list:
        try:
            raw_src = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            errors[path] = str(e)
            continue
        clean_src = _strip_comments_preserve_lines(raw_src)
        enums = _extract_enums(clean_src)
        fns = _extract_methods(raw_src, clean_src, enums)
        parsed.append((path, clean_src, fns))
        by_path[path] = (clean_src, fns)

    reach = _compute_cs_reachability(parsed)

    results: list[tuple[Path, ScanResult]] = []
    for path in path_list:
        if path in errors:
            results.append((path, ScanResult(candidates=[], error=errors[path])))
        else:
            clean_src, fns = by_path[path]
            results.append((path, _scan_parsed_cs_file(path, clean_src, fns, reach)))
    return results
