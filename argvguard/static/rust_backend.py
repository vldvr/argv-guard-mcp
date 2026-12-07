"""Zero-dependency Rust static analyzer backend for MCP servers.

Parses Rust source files (`.rs`) directly in Python — no external `rustc` or
crate dependencies required — and emits standard `Candidate` objects into the
shared `argvguard.static.detect` pipeline.

Supports:
  - MCP tool discovery: `#[tool(...)]`, `#[rmcp::tool(...)]`, `#[mcp_tool(...)]`,
    `Parameters<T>` typed input structs, Rust `enum` parameter constraints, and
    intra-file helper reachability.
  - CWE-88 (Argument Injection): `std::process::Command` / `tokio::process::Command`
    chained `.arg(...)` / `.args([...])` and multi-statement `let mut cmd = ...;`
    builders, including `--` separator, option-form (`format!("--x={}", p)`),
    and option-value roles.
  - CWE-78 (OS Command Injection): shell invocation (`sh -c`, `bash -c`, `cmd /C`)
    with interpolated params, and dynamic `Command::new(param)`.
  - CWE-22 (Path Traversal): `std::fs` / `tokio::fs` / `File::open|create` /
    `OpenOptions` with tainted paths (cleared by `canonicalize()` + `starts_with()`).
  - CWE-918 (SSRF): `reqwest` / `ureq` / `surf` outbound HTTP calls with tainted
    URLs (filtering fixed-origin URLs and URL host allowlists).
  - CWE-89 (SQL Injection): `sqlx::query` / `sqlx::query_as` / `rusqlite` /
    `execute` / `prepare` with tainted `format!` SQL queries.
  - CWE-306 / CWE-942 (HTTP/SSE Transport Security): unauthenticated `0.0.0.0`
    binds (`TcpListener::bind`, `SocketAddr`) and permissive CORS with credentials.
  - CWE-200 (Sensitive Data Leak): returning `std::env::vars()` or secret env vars.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate, ScanResult
from . import treesitter_ext


# ---------------------------------------------------------------------------
# Lightweight Rust lexical helpers (strip comments/strings cleanly)
# ---------------------------------------------------------------------------
def _strip_comments_preserve_lines(src: str) -> str:
    """Replace // and /* */ comments with spaces while preserving newlines and string literals."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Raw string literal r#"..."# or r"..."
        if ch == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                end_seq = '"' + ("#" * hashes)
                k = src.find(end_seq, j + 1)
                if k == -1:
                    out.append(src[i:])
                    break
                out.append(src[i : k + len(end_seq)])
                i = k + len(end_seq)
                continue
        # Normal string literal
        if ch == '"':
            j = i + 1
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
        # Block comment (supports nesting in Rust)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    if src[j] == "\n":
                        out.append("\n")
                    else:
                        out.append(" ")
                    j += 1
            out.append("  ")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching(src: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find matching delimiter index starting at open_idx, ignoring strings."""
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
            # char literal like '-'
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
    """Split a Rust expression list by top-level comma (respecting (), [], {}, <> and strings)."""
    parts: list[str] = []
    buf: list[str] = []
    d_paren = d_brack = d_brace = 0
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
        elif ch == sep and d_paren == 0 and d_brack == 0 and d_brace == 0:
            part = "".join(buf).strip()
            if part:
                parts.append(part)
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


def _unquote_rust_str(expr: str) -> Optional[str]:
    s = expr.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        if '"' not in inner.replace('\\"', ""):
            return inner.replace('\\"', '"').replace("\\\\", "\\")
    m = re.match(r'^r(#*)"(.*)"\1$', s, re.S)
    if m:
        return m.group(2)
    return None


# ---------------------------------------------------------------------------
# Struct / Enum / Function extraction
# ---------------------------------------------------------------------------
@dataclass
class _StructInfo:
    name: str
    fields: dict[str, str] = field(default_factory=dict)  # field_name -> type_str
    field_docs: dict[str, str] = field(default_factory=dict)
    line: int = 1


@dataclass
class _EnumInfo:
    name: str
    variants: list[str] = field(default_factory=list)
    line: int = 1


@dataclass
class _FnInfo:
    name: str
    tool_name: str
    is_mcp_tool: bool
    params: list[str]
    param_types: dict[str, str]
    struct_param_aliases: dict[str, str]  # var_name -> struct_name (e.g. "params" -> "GitArgs")
    constrained_params: set[str]
    body: str
    body_offset: int
    line: int
    description: str = ""
    annotations: dict[str, object] = field(default_factory=dict)


_TOOL_ATTR_RE = re.compile(
    r"#\[\s*(?:(?:rmcp|mcp_macros|rust_mcp_sdk)::)?(?:tool|mcp_tool)\b([^\]]*)\]",
    re.S,
)
_STRUCT_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\{")
_ENUM_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\{")
_FN_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\("
)


def _extract_enums(clean_src: str) -> dict[str, _EnumInfo]:
    enums: dict[str, _EnumInfo] = {}
    for m in _ENUM_RE.finditer(clean_src):
        name = m.group(1)
        end = _find_matching(clean_src, m.end() - 1, "{", "}")
        if end == -1:
            continue
        body = clean_src[m.end() : end]
        variants: list[str] = []
        for part in _split_top_level(body):
            # strip attributes like #[serde(rename = "...")]
            cleaned = re.sub(r"#\[[^\]]*\]", "", part).strip()
            vm = re.match(r"^([A-Za-z_]\w*)", cleaned)
            if vm:
                variants.append(vm.group(1))
        enums[name] = _EnumInfo(name=name, variants=variants, line=_line_of(clean_src, m.start()))
    return enums


def _extract_structs(raw_src: str, clean_src: str) -> dict[str, _StructInfo]:
    structs: dict[str, _StructInfo] = {}
    for m in _STRUCT_RE.finditer(clean_src):
        name = m.group(1)
        end = _find_matching(clean_src, m.end() - 1, "{", "}")
        if end == -1:
            continue
        raw_body = raw_src[m.end() : end]
        clean_body = clean_src[m.end() : end]
        fields: dict[str, str] = {}
        field_docs: dict[str, str] = {}
        for part in _split_top_level(clean_body):
            cleaned = re.sub(r"#\[[^\]]*\]", "", part).strip()
            fm = re.match(r"^(?:pub(?:\([^)]*\))?\s+)?([A-Za-z_]\w*)\s*:\s*(.+)$", cleaned, re.S)
            if fm:
                fname = fm.group(1)
                ftype = fm.group(2).strip()
                fields[fname] = ftype
        # Extract doc comments / #[schemars(description = "...")] from raw_body
        pending_docs: list[str] = []
        for line in raw_body.splitlines():
            s = line.strip()
            if s.startswith("///"):
                pending_docs.append(s[3:].strip())
                continue
            dm = re.search(r'description\s*=\s*"((?:[^"\\]|\\.)*)"', s)
            if dm and s.startswith("#["):
                pending_docs.append(dm.group(1))
                continue
            if s.startswith("#[") or not s:
                continue
            fm = re.match(r"^(?:pub(?:\([^)]*\))?\s+)?([A-Za-z_]\w*)\s*:", s)
            if fm and pending_docs:
                field_docs[fm.group(1)] = " ".join(pending_docs).strip()
                pending_docs = []
            else:
                pending_docs = []
        structs[name] = _StructInfo(
            name=name,
            fields=fields,
            field_docs=field_docs,
            line=_line_of(clean_src, m.start()),
        )
    return structs


def _extract_preceding_attrs_and_docs(raw_src: str, fn_start: int) -> tuple[list[str], str]:
    """Walk backwards from fn_start to collect contiguous #[...] attributes and /// doc comments."""
    prefix = raw_src[:fn_start]
    lines = prefix.splitlines()
    attrs: list[str] = []
    docs: list[str] = []
    idx = len(lines) - 1
    in_attr = False
    attr_buf: list[str] = []
    while idx >= 0:
        s = lines[idx].strip()
        if not s:
            if attrs or docs or in_attr:
                break
            idx -= 1
            continue
        if in_attr:
            attr_buf.append(s)
            if s.startswith("#["):
                attrs.append(" ".join(reversed(attr_buf)))
                attr_buf = []
                in_attr = False
            idx -= 1
            continue
        if s.startswith("///"):
            docs.append(s[3:].strip())
            idx -= 1
            continue
        if s.startswith("#[") and s.endswith("]"):
            attrs.append(s)
            idx -= 1
            continue
        if s.endswith("]") and not s.startswith("}") and not s.endswith(";"):
            in_attr = True
            attr_buf = [s]
            idx -= 1
            continue
        break
    return list(reversed(attrs)), " ".join(reversed(docs)).strip()


def _parse_tool_attr(attrs: list[str]) -> tuple[bool, Optional[str], Optional[str], dict[str, object]]:
    """Return (is_tool, custom_name, attr_description, annotations)."""
    for a in attrs:
        m = _TOOL_ATTR_RE.search(a)
        if not m:
            continue
        inner = m.group(1) or ""
        nm = re.search(r'\bname\s*=\s*"((?:[^"\\]|\\.)*)"', inner)
        dm = re.search(r'\bdescription\s*=\s*"((?:[^"\\]|\\.)*)"', inner)
        ann: dict[str, object] = {}
        for key, canonical in (
            ("read_only_hint", "readOnlyHint"),
            ("readOnlyHint", "readOnlyHint"),
            ("destructive_hint", "destructiveHint"),
            ("destructiveHint", "destructiveHint"),
            ("idempotent_hint", "idempotentHint"),
            ("open_world_hint", "openWorldHint"),
            ("openWorldHint", "openWorldHint"),
        ):
            am = re.search(rf"\b{key}\s*=\s*(true|false)\b", inner)
            if am:
                ann[canonical] = am.group(1) == "true"
        return True, (nm.group(1) if nm else None), (dm.group(1) if dm else None), ann
    return False, None, None, {}


def _base_type_name(type_str: str) -> str:
    t = type_str.strip().lstrip("&")
    t = re.sub(r"^mut\s+", "", t)
    m = re.match(r"^(?:Option|Vec|Box|Arc)\s*<\s*([A-Za-z_]\w*)", t)
    if m:
        return m.group(1)
    m = re.match(r"^(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)", t)
    return m.group(1) if m else t


def _parse_fn_params(
    param_str: str,
    structs: dict[str, _StructInfo],
    enums: dict[str, _EnumInfo],
) -> tuple[list[str], dict[str, str], dict[str, str], set[str]]:
    """Extract parameter names, types, struct aliases, and enum-constrained params."""
    params: list[str] = []
    param_types: dict[str, str] = {}
    struct_aliases: dict[str, str] = {}
    constrained: set[str] = set()

    for raw in _split_top_level(param_str):
        part = re.sub(r"#\[[^\]]*\]", "", raw).strip()
        if not part or part in ("self", "&self", "&mut self", "mut self"):
            continue
        if ":" not in part:
            continue
        lhs, rhs = part.split(":", 1)
        lhs = lhs.strip()
        rhs = rhs.strip()

        # rmcp pattern: Parameters(Args { a, b }): Parameters<Args>
        m_param_wrap = re.match(r"^(?:[A-Za-z_]\w*::)*Parameters\s*<\s*([A-Za-z_]\w*)\s*>$", rhs)
        struct_name = m_param_wrap.group(1) if m_param_wrap else _base_type_name(rhs)

        # Destructured struct in Parameters(Args { field1, field2 }) or Args { field1, field2 }
        brace_idx = lhs.find("{")
        if brace_idx != -1:
            brace_end = _find_matching(lhs, brace_idx, "{", "}")
            inner = lhs[brace_idx + 1 : brace_end] if brace_end != -1 else ""
            st = structs.get(struct_name)
            for fitem in _split_top_level(inner):
                fitem = fitem.strip()
                if fitem == ".." or not fitem:
                    continue
                # field: local_var OR mut field OR field
                if ":" in fitem:
                    orig_f, local_v = [x.strip() for x in fitem.split(":", 1)]
                    local_v = re.sub(r"^mut\s+", "", local_v)
                else:
                    orig_f = re.sub(r"^mut\s+", "", fitem)
                    local_v = orig_f
                if re.match(r"^[A-Za-z_]\w*$", local_v):
                    params.append(local_v)
                    ft = st.fields.get(orig_f, "") if st else ""
                    param_types[local_v] = ft
                    if _base_type_name(ft) in enums:
                        constrained.add(local_v)
            continue

        # Parameters(args): Parameters<MyArgs>
        m_tuple = re.match(r"^(?:[A-Za-z_]\w*::)*Parameters\s*\(\s*(?:mut\s+)?([A-Za-z_]\w*)\s*\)$", lhs)
        if m_tuple:
            var_name = m_tuple.group(1)
            struct_aliases[var_name] = struct_name
            st = structs.get(struct_name)
            if st:
                for fname, ftype in st.fields.items():
                    params.append(fname)
                    param_types[fname] = ftype
                    if _base_type_name(ftype) in enums:
                        constrained.add(fname)
            else:
                params.append(var_name)
                param_types[var_name] = rhs
            continue

        # Normal param: `mut name: Type` or `name: Type`
        var_name = re.sub(r"^mut\s+", "", lhs).strip()
        if not re.match(r"^[A-Za-z_]\w*$", var_name):
            continue
        if struct_name in structs:
            struct_aliases[var_name] = struct_name
            st = structs[struct_name]
            for fname, ftype in st.fields.items():
                params.append(fname)
                param_types[fname] = ftype
                if _base_type_name(ftype) in enums:
                    constrained.add(fname)
        else:
            params.append(var_name)
            param_types[var_name] = rhs
            if _base_type_name(rhs) in enums:
                constrained.add(var_name)

    return params, param_types, struct_aliases, constrained


def _extract_functions(
    raw_src: str,
    clean_src: str,
    structs: dict[str, _StructInfo],
    enums: dict[str, _EnumInfo],
) -> list[_FnInfo]:
    ts_fns = treesitter_ext.extract_ast_functions("rust", raw_src, clean_src)
    if ts_fns is not None:
        fns_ts: list[_FnInfo] = []
        for af in ts_fns:
            attrs = list(af.attrs)
            _, doc = _extract_preceding_attrs_and_docs(raw_src, af.sig_start)
            is_tool, custom_name, attr_desc, ann = _parse_tool_attr(attrs)
            params, param_types, struct_aliases, constrained = _parse_fn_params(
                af.params_raw, structs, enums
            )
            fns_ts.append(
                _FnInfo(
                    name=af.name,
                    tool_name=custom_name or af.name,
                    is_mcp_tool=is_tool,
                    params=params,
                    param_types=param_types,
                    struct_param_aliases=struct_aliases,
                    constrained_params=constrained,
                    body=af.body,
                    body_offset=af.body_offset,
                    line=af.line,
                    description=attr_desc or doc,
                    annotations=ann,
                )
            )
        return fns_ts

    fns: list[_FnInfo] = []
    for m in _FN_RE.finditer(clean_src):
        fn_name = m.group(1)
        paren_open = m.end() - 1
        paren_close = _find_matching(clean_src, paren_open, "(", ")")
        if paren_close == -1:
            continue
        # Find body opening '{' (skip return type / where clause)
        brace_open = clean_src.find("{", paren_close + 1)
        semi = clean_src.find(";", paren_close + 1)
        if brace_open == -1 or (semi != -1 and semi < brace_open):
            # Trait signature without body
            continue
        brace_close = _find_matching(clean_src, brace_open, "{", "}")
        if brace_close == -1:
            continue

        attrs, doc = _extract_preceding_attrs_and_docs(raw_src, m.start())
        is_tool, custom_name, attr_desc, ann = _parse_tool_attr(attrs)
        param_str = clean_src[paren_open + 1 : paren_close]
        params, param_types, struct_aliases, constrained = _parse_fn_params(param_str, structs, enums)

        fns.append(
            _FnInfo(
                name=fn_name,
                tool_name=custom_name or fn_name,
                is_mcp_tool=is_tool,
                params=params,
                param_types=param_types,
                struct_param_aliases=struct_aliases,
                constrained_params=constrained,
                body=clean_src[brace_open + 1 : brace_close],
                body_offset=brace_open + 1,
                line=_line_of(clean_src, m.start()),
                description=attr_desc or doc,
                annotations=ann,
            )
        )
    return fns


# ---------------------------------------------------------------------------
# Intra-function taint & guard analysis
# ---------------------------------------------------------------------------
_SHELL_BINARIES = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"}
_FS_SINKS = (
    "std::fs::read_to_string",
    "std::fs::read",
    "std::fs::write",
    "std::fs::remove_file",
    "std::fs::remove_dir_all",
    "std::fs::remove_dir",
    "std::fs::copy",
    "std::fs::rename",
    "std::fs::File::open",
    "std::fs::File::create",
    "tokio::fs::read_to_string",
    "tokio::fs::read",
    "tokio::fs::write",
    "tokio::fs::remove_file",
    "tokio::fs::remove_dir_all",
    "tokio::fs::File::open",
    "tokio::fs::File::create",
    "fs::read_to_string",
    "fs::read",
    "fs::write",
    "fs::remove_file",
    "fs::remove_dir_all",
    "File::open",
    "File::create",
)
_HTTP_FREE_SINKS = ("reqwest::get", "ureq::get", "ureq::post", "surf::get", "surf::post")
_HTTP_METHOD_RE = re.compile(r"\b([A-Za-z_]\w*)\.(get|post|put|delete|patch|head|request)\s*\(")
_SQL_SINKS_RE = re.compile(
    r"\b(?:sqlx::query(?:_as|_scalar)?|rusqlite::Connection::execute|"
    r"[A-Za-z_]\w*\.(?:execute|query|query_row|prepare|batch_execute))\s*(?:::<[^>]*>)?\s*\("
)
_FIXED_ORIGIN_FMT_RE = re.compile(r'^\s*format!\s*\(\s*"https?://[A-Za-z0-9._:-]+/')


def _build_taint_map(fn: _FnInfo) -> dict[str, str]:
    """Map variable / field expressions to their originating tool parameter name."""
    taint: dict[str, str] = {}
    for p in fn.params:
        taint[p] = p
    for alias in fn.struct_param_aliases:
        # e.g. params.path -> "path"
        for p in fn.params:
            taint[f"{alias}.{p}"] = p
            taint[f"{alias}.0.{p}"] = p

    # Single-pass local `let [mut] x [: T] = rhs;` propagation
    for m in re.finditer(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:[^=]+)?\s*=\s*([^;]+);", fn.body):
        var = m.group(1)
        rhs = m.group(2)
        src_p = _expr_taint(rhs, taint)
        if src_p:
            taint[var] = src_p
    return taint


def _expr_taint(expr: str, taint: dict[str, str]) -> Optional[str]:
    """Return originating parameter name if `expr` references any tainted symbol."""
    # Check dotted field accesses first (e.g. `params.repo`)
    for key in sorted(taint.keys(), key=len, reverse=True):
        if "." in key:
            if re.search(rf"\b{re.escape(key)}\b", expr):
                return taint[key]
    # Check plain identifiers (outside string literals)
    stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expr)
    for tok in re.findall(r"\b([A-Za-z_]\w*)\b", stripped):
        if tok in taint:
            return taint[tok]
    # Also check Rust format! interpolated identifiers like `format!("--output={path}")`
    for fmt_lit in re.findall(r'"((?:[^"\\]|\\.)*)"', expr):
        for interp in re.findall(r"\{([A-Za-z_]\w*)(?::[^}]*)?\}", fmt_lit):
            if interp in taint:
                return taint[interp]
    return None


def _collect_guards(fn: _FnInfo, taint: dict[str, str]) -> list[Mitigation]:
    """Recognize Rust security guards in fn.body."""
    mitigations: list[Mitigation] = []
    seen: set[tuple[str, Optional[str]]] = set()

    def _add(kind: str, param: Optional[str], detail: str) -> None:
        key = (kind, param)
        if key not in seen:
            seen.add(key)
            mitigations.append(Mitigation(kind=kind, detail=detail, param=param))

    body = fn.body
    # 1. Dash check: `x.starts_with('-')` or `x.starts_with("-")`
    for m in re.finditer(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.starts_with\(\s*(?:'-'|\"-\")\s*\)", body):
        p = _expr_taint(m.group(1), taint)
        if p:
            _add("dash_check", p, f"{m.group(0)} check")

    # 2. Allowlist: `matches!(x..., "a" | "b")` or `ALLOWED.contains(&x...)`
    for m in re.finditer(r"\bmatches!\s*\(\s*([^,]+),\s*([^)]+)\)", body):
        p = _expr_taint(m.group(1), taint)
        if p and '"' in m.group(2):
            _add("allowlist", p, f"matches! allowlist on {p}")
    for m in re.finditer(r"\b([A-Z_][A-Z0-9_]*)\s*\.contains\s*\(\s*&?\s*([^)]+)\)", body):
        p = _expr_taint(m.group(2), taint)
        if p:
            _add("allowlist", p, f"{m.group(1)}.contains() allowlist")

    # 3. Path canonicalize + starts_with confinement
    if ".canonicalize(" in body and ".starts_with(" in body:
        for p in fn.params:
            _add("path_confinement", p, "Path::canonicalize() + starts_with() confinement")

    # 4. SSRF host/IP validation (Url::parse + host allowlist or is_private/is_loopback)
    if ("Url::parse" in body or "url::Url" in body) and (
        "is_loopback" in body or "is_private" in body or "host_str" in body
    ):
        for p in fn.params:
            _add("url_host_allowlist", p, "Url::parse host/IP validation")

    return mitigations


def _classify_arg_elem(
    idx: int,
    expr: str,
    prev_el: Optional[ArgvElem],
    taint: dict[str, str],
) -> ArgvElem:
    lit = _unquote_rust_str(expr)
    if lit is not None:
        return ArgvElem(
            index=idx,
            is_literal=True,
            literal_value=lit,
            tainted=False,
            source_param=None,
            role=Role.UNKNOWN,
            src=expr.strip()[:80],
        )
    src_p = _expr_taint(expr, taint)
    if src_p is None:
        return ArgvElem(
            index=idx,
            is_literal=False,
            literal_value=None,
            tainted=False,
            source_param=None,
            role=Role.UNKNOWN,
            src=expr.strip()[:80],
        )
    # Determine role: option_form (`format!("--flag={}", p)`), option_value (after literal `-flag`), or positional
    role = Role.POSITIONAL
    fmt_m = re.match(r'^\s*format!\s*\(\s*"(-[^"]*)"', expr)
    if fmt_m:
        role = Role.OPTION_FORM
        src_snippet = f'"{fmt_m.group(1)}"'
    else:
        src_snippet = expr.strip()[:80]
        if prev_el is not None and prev_el.is_literal and prev_el.literal_value and prev_el.literal_value.startswith("-"):
            role = Role.OPTION_VALUE
    return ArgvElem(
        index=idx,
        is_literal=False,
        literal_value=None,
        tainted=True,
        source_param=src_p,
        role=role,
        src=src_snippet,
    )


def _extract_command_calls(
    fn: _FnInfo,
    tool: Tool,
    taint: dict[str, str],
    mitigations: list[Mitigation],
    file_str: str,
    clean_src: str,
) -> list[Candidate]:
    """Extract `Command::new(...)` chains and multi-statement `let mut cmd = Command::new(...);` builders."""
    out: list[Candidate] = []
    body = fn.body
    cmd_re = re.compile(r"\b(?:(?:std|tokio)::process::)?Command::new\s*\(")

    for m in cmd_re.finditer(body):
        open_p = m.end() - 1
        close_p = _find_matching(body, open_p, "(", ")")
        if close_p == -1:
            continue
        bin_expr = body[open_p + 1 : close_p].strip()
        bin_lit = _unquote_rust_str(bin_expr)
        line_no = _line_of(clean_src, fn.body_offset + m.start())

        # Check if assigned to a local variable: `let mut cmd = Command::new(...);`
        line_start = body.rfind("\n", 0, m.start()) + 1
        prefix_line = body[line_start : m.start()]
        var_m = re.search(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*$", prefix_line)
        cmd_var = var_m.group(1) if var_m else None

        # Collect chained `.arg(...)` / `.args(...)` immediately after `Command::new(...)`
        arg_exprs: list[str] = []
        cursor = close_p + 1
        while cursor < len(body):
            ws = re.match(r"\s*\.\s*(arg|args)\s*\(", body[cursor:])
            if not ws:
                # skip other chained methods like `.current_dir(...)`, `.env(...)`
                other = re.match(r"\s*\.\s*([A-Za-z_]\w*)\s*\(", body[cursor:])
                if other:
                    p_open = cursor + other.end() - 1
                    p_close = _find_matching(body, p_open, "(", ")")
                    if p_close != -1:
                        cursor = p_close + 1
                        continue
                break
            method = ws.group(1)
            p_open = cursor + ws.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                break
            inner = body[p_open + 1 : p_close].strip()
            if method == "arg":
                arg_exprs.append(inner)
            else:
                arg_exprs.extend(_unpack_args_slice(inner))
            cursor = p_close + 1

        # If bound to a variable, also collect subsequent `cmd.arg(...)` / `cmd.args(...)` in the same fn
        if cmd_var:
            var_call_re = re.compile(rf"\b{re.escape(cmd_var)}\s*\.\s*(arg|args)\s*\(")
            for vm in var_call_re.finditer(body, cursor):
                p_open = vm.end() - 1
                p_close = _find_matching(body, p_open, "(", ")")
                if p_close == -1:
                    continue
                inner = body[p_open + 1 : p_close].strip()
                if vm.group(1) == "arg":
                    arg_exprs.append(inner)
                else:
                    arg_exprs.extend(_unpack_args_slice(inner))

        # Dynamic binary controlled by user param -> CWE-78
        if bin_lit is None:
            src_p = _expr_taint(bin_expr, taint)
            if src_p:
                argv = [
                    ArgvElem(0, False, None, False, None, Role.UNKNOWN, "Command::new"),
                    ArgvElem(1, False, None, True, src_p, Role.SHELL_CMD, bin_expr[:80]),
                ]
                out.append(
                    Candidate(
                        tool=tool,
                        site=ExecSite(
                            kind="Command::new",
                            binary="shell",
                            binary_dynamic=True,
                            argv=argv,
                            file=file_str,
                            line=line_no,
                        ),
                        subcommand=None,
                        mitigations=list(mitigations),
                        constrained_params=set(fn.constrained_params),
                        cwe="CWE-78",
                    )
                )
            continue

        # Normalize binary basename (e.g. "/usr/bin/git" -> "git")
        bin_name = Path(bin_lit).name

        # Build argv elements
        argv: list[ArgvElem] = [
            ArgvElem(0, True, bin_name, False, None, Role.UNKNOWN, f'"{bin_lit}"')
        ]
        for expr in arg_exprs:
            el = _classify_arg_elem(len(argv), expr, argv[-1], taint)
            argv.append(el)

        # Shell invocation (sh -c <tainted>, bash -c <tainted>, cmd /C <tainted>) -> CWE-78
        if bin_name in _SHELL_BINARIES:
            tainted_shell = [e for e in argv[1:] if e.tainted]
            if tainted_shell:
                shell_argv = [argv[0]] + [
                    ArgvElem(
                        e.index, False, None, True, e.source_param, Role.SHELL_CMD, e.src
                    )
                    for e in tainted_shell
                ]
                out.append(
                    Candidate(
                        tool=tool,
                        site=ExecSite(
                            kind="Command::new",
                            binary=bin_name,
                            binary_dynamic=False,
                            argv=shell_argv,
                            file=file_str,
                            line=line_no,
                        ),
                        subcommand=None,
                        mitigations=list(mitigations),
                        constrained_params=set(fn.constrained_params),
                        cwe="CWE-78",
                    )
                )
                continue

        # Otherwise emit CWE-88 Candidate for the shared detect.py engine
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind="Command::new",
                    binary=bin_name,
                    binary_dynamic=False,
                    argv=argv,
                    file=file_str,
                    line=line_no,
                ),
                subcommand=None,
                mitigations=list(mitigations),
                constrained_params=set(fn.constrained_params),
                cwe="CWE-88",
            )
        )
    return out


def _unpack_args_slice(inner: str) -> list[str]:
    """Unpack `&["a", &b]`, `["a", b]`, or `vec!["a", b]` into individual argument expressions."""
    s = inner.strip()
    m = re.match(r"^(?:&|vec!)\s*\[(.*)\]$", s, re.S)
    if m:
        return _split_top_level(m.group(1))
    if s.startswith("[") and s.endswith("]"):
        return _split_top_level(s[1:-1])
    return [s] if s else []


def _extract_other_sinks(
    fn: _FnInfo,
    tool: Tool,
    taint: dict[str, str],
    mitigations: list[Mitigation],
    file_str: str,
    clean_src: str,
) -> list[Candidate]:
    out: list[Candidate] = []
    body = fn.body

    # 1. CWE-22: Filesystem sinks
    fs_pat = "|".join(re.escape(s) for s in _FS_SINKS)
    for m in re.finditer(rf"\b({fs_pat})\s*\(", body):
        kind = m.group(1)
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if not args:
            continue
        path_arg = args[0]
        src_p = _expr_taint(path_arg, taint)
        if not src_p:
            continue
        line_no = _line_of(clean_src, fn.body_offset + m.start())
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind=kind,
                    binary="fs",
                    binary_dynamic=False,
                    argv=[
                        ArgvElem(0, True, kind, False, None, Role.UNKNOWN, kind),
                        ArgvElem(1, False, None, True, src_p, Role.PATH_ARG, path_arg[:80]),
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

    # 2. CWE-918: Outbound HTTP / SSRF
    http_free_pat = "|".join(re.escape(s) for s in _HTTP_FREE_SINKS)
    for m in re.finditer(rf"\b({http_free_pat})\s*\(", body):
        kind = m.group(1)
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if not args:
            continue
        url_arg = args[0]
        if _FIXED_ORIGIN_FMT_RE.match(url_arg):
            continue
        src_p = _expr_taint(url_arg, taint)
        if not src_p:
            continue
        line_no = _line_of(clean_src, fn.body_offset + m.start())
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind=kind,
                    binary="http",
                    binary_dynamic=False,
                    argv=[
                        ArgvElem(0, True, kind, False, None, Role.UNKNOWN, kind),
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

    # reqwest::Client / http_client .get(url) / .post(url)
    if "reqwest" in clean_src or "ureq" in clean_src or "Client::new" in clean_src or "http_client" in body:
        for m in _HTTP_METHOD_RE.finditer(body):
            recv, meth = m.group(1), m.group(2)
            if recv in ("map", "headers", "params", "args", "env", "config", "state", "self"):
                continue
            p_open = m.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                continue
            args = _split_top_level(body[p_open + 1 : p_close])
            if not args:
                continue
            url_arg = args[1] if (meth == "request" and len(args) >= 2) else args[0]
            if _FIXED_ORIGIN_FMT_RE.match(url_arg):
                continue
            src_p = _expr_taint(url_arg, taint)
            if not src_p:
                continue
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind=f"reqwest::Client.{meth}",
                        binary="http",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, f"reqwest::Client.{meth}", False, None, Role.UNKNOWN, f"{recv}.{meth}"),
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

    # 3. CWE-89: SQL injection via format! in sqlx / rusqlite / execute
    for m in _SQL_SINKS_RE.finditer(body):
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if not args:
            continue
        q_arg = args[0]
        # Only flag if the query expression is dynamically formatted (format! or tainted var)
        is_dynamic_sql = "format!" in q_arg or (
            _unquote_rust_str(q_arg) is None and q_arg.lstrip("&").strip() in taint
        )
        if not is_dynamic_sql:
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

    # 4. CWE-200: Returning all env vars (`std::env::vars()`) from a tool
    if fn.is_mcp_tool:
        for m in re.finditer(r"\b(?:std::)?env::vars\s*\(\s*\)", body):
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="std::env::vars",
                        binary="env",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "std::env::vars", False, None, Role.UNKNOWN, "std::env::vars()"),
                            ArgvElem(1, False, None, True, "env", Role.SECRET_LEAK, "std::env::vars()"),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    mitigations=[],
                    constrained_params=set(),
                    cwe="CWE-200",
                )
            )

    return out


def _extract_transport_sinks(clean_src: str, file_str: str) -> list[Candidate]:
    """File-level HTTP/SSE MCP transport checks (CWE-306, CWE-942)."""
    out: list[Candidate] = []
    has_auth = bool(re.search(r"\b(Authorization|Bearer|auth_middleware|require_auth|validate_token)\b", clean_src))

    # CWE-306: Unauthenticated bind on 0.0.0.0
    if not has_auth:
        for m in re.finditer(r'(?:TcpListener::bind|bind)\s*\(\s*"(0\.0\.0\.0:\d+)"\s*\)', clean_src):
            line_no = _line_of(clean_src, m.start())
            tool = Tool(name="<transport>", params=[], is_mcp_tool=True, file=file_str, line=line_no)
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="TcpListener::bind",
                        binary="transport",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "TcpListener::bind", False, None, Role.UNKNOWN, "TcpListener::bind"),
                            ArgvElem(1, True, m.group(1), True, "bind_addr", Role.TRANSPORT_BIND, m.group(0)[:80]),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    cwe="CWE-306",
                )
            )

    # CWE-942: Permissive CORS (`CorsLayer::permissive()` or `AllowOrigin::any()` with credentials)
    for m in re.finditer(r"\bCorsLayer::permissive\s*\(\s*\)", clean_src):
        line_no = _line_of(clean_src, m.start())
        tool = Tool(name="<transport>", params=[], is_mcp_tool=True, file=file_str, line=line_no)
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind="CorsLayer::permissive",
                    binary="cors",
                    binary_dynamic=False,
                    argv=[
                        ArgvElem(0, True, "CorsLayer::permissive", False, None, Role.UNKNOWN, "CorsLayer::permissive()"),
                        ArgvElem(1, True, "*", True, "cors_origin", Role.CORS_POLICY, "CorsLayer::permissive()"),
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
# Public API (mirrors python_backend / go_backend)
# ---------------------------------------------------------------------------
def extract_rust_tools(path: Path) -> list[_FnInfo]:
    """Return parsed Rust MCP tool functions (used by prompt_poison & schema_diff)."""
    raw_src = path.read_text(encoding="utf-8", errors="replace")
    clean_src = _strip_comments_preserve_lines(raw_src)
    enums = _extract_enums(clean_src)
    structs = _extract_structs(raw_src, clean_src)
    fns = _extract_functions(raw_src, clean_src, structs, enums)
    return [f for f in fns if f.is_mcp_tool]


def extract_rust_schemas_meta(path: Path) -> tuple[list[_FnInfo], dict[str, _StructInfo], dict[str, _EnumInfo]]:
    """Return (tool_fns, structs, enums) for schema_diff and prompt_poison."""
    raw_src = path.read_text(encoding="utf-8", errors="replace")
    clean_src = _strip_comments_preserve_lines(raw_src)
    enums = _extract_enums(clean_src)
    structs = _extract_structs(raw_src, clean_src)
    fns = _extract_functions(raw_src, clean_src, structs, enums)
    return [f for f in fns if f.is_mcp_tool], structs, enums


def _rust_module_name(path: Path) -> str:
    """Derive Rust module stem from file path (`foo.rs` or `foo/mod.rs` -> 'foo')."""
    if path.name == "mod.rs":
        return path.parent.name
    if path.name in ("lib.rs", "main.rs"):
        return "crate"
    return path.stem


def _extract_rust_uses(clean_src: str) -> tuple[dict[str, tuple[str, str]], dict[str, str]]:
    """Extract `use` bindings from a Rust source file.

    Returns:
      symbol_imports: local_alias -> (module_hint, target_fn_name)
      module_imports: local_mod_alias -> module_name
    """
    symbol_imports: dict[str, tuple[str, str]] = {}
    module_imports: dict[str, str] = {}

    # 1. Grouped imports: `use crate::foo::{a, b as c};`
    for m in re.finditer(r"\buse\s+([A-Za-z0-9_:]+)::\{([^}]+)\}\s*;", clean_src):
        prefix = m.group(1)
        mod_hint = prefix.split("::")[-1]
        for raw_item in m.group(2).split(","):
            item = raw_item.strip()
            if not item or item == "self":
                continue
            if " as " in item:
                orig, alias = [p.strip() for p in item.split(" as ", 1)]
            else:
                orig = alias = item.split("::")[-1]
            symbol_imports[alias] = (mod_hint, orig)

    # 2. Simple imports: `use crate::foo::bar;` or `use crate::foo::bar as baz;`
    for m in re.finditer(r"\buse\s+([A-Za-z0-9_:]+)(?:\s+as\s+([A-Za-z_]\w*))?\s*;", clean_src):
        full = m.group(1)
        alias = m.group(2)
        parts = [p for p in full.split("::") if p and p not in ("crate", "self", "super")]
        if not parts:
            continue
        last = parts[-1]
        local = alias or last
        if len(parts) >= 2:
            symbol_imports[local] = (parts[-2], last)
            module_imports[local] = last
        else:
            module_imports[local] = last

    return symbol_imports, module_imports


def _compute_rust_crate_reachability(
    parsed_files: list[tuple[Path, str, list[_FnInfo]]],
) -> dict[tuple[Path, str, int], tuple[bool, str, list[str]]]:
    """Build a crate-wide call graph across `.rs` files and BFS from MCP tools."""
    from collections import deque

    # Node ID: (path, fn.name, fn.line)
    nodes: dict[tuple[Path, str, int], _FnInfo] = {}
    by_file_fn: dict[tuple[Path, str], list[tuple[Path, str, int]]] = {}
    by_mod_fn: dict[tuple[str, str], list[tuple[Path, str, int]]] = {}
    by_name: dict[str, list[tuple[Path, str, int]]] = {}
    file_uses: dict[Path, tuple[dict[str, tuple[str, str]], dict[str, str]]] = {}

    for path, clean_src, fns in parsed_files:
        mod_name = _rust_module_name(path)
        file_uses[path] = _extract_rust_uses(clean_src)
        for fn in fns:
            nid = (path, fn.name, fn.line)
            nodes[nid] = fn
            by_file_fn.setdefault((path, fn.name), []).append(nid)
            by_mod_fn.setdefault((mod_name, fn.name), []).append(nid)
            by_name.setdefault(fn.name, []).append(nid)

    # Build adjacency list: caller_nid -> list[(callee_nid, grade)]
    edges: dict[tuple[Path, str, int], list[tuple[tuple[Path, str, int], str]]] = {}
    qual_call_re = re.compile(r"\b([A-Za-z_]\w*(?:::[A-Za-z_]\w*)+)\s*\(")
    method_call_re = re.compile(r"\.\s*([A-Za-z_]\w*)\s*\(")
    bare_call_re = re.compile(r"(?<![.:])(?<!::)\b([A-Za-z_]\w*)\s*\(")
    _RUST_KW = {
        "if", "while", "for", "match", "return", "let", "fn", "async", "await",
        "Some", "None", "Ok", "Err", "Box", "Vec", "String", "format", "println",
    }

    for path, _clean_src, fns in parsed_files:
        sym_imp, mod_imp = file_uses[path]
        for fn in fns:
            src_nid = (path, fn.name, fn.line)
            body = fn.body
            out_edges: list[tuple[tuple[Path, str, int], str]] = []
            seen_targets: set[tuple[Path, str, int]] = set()

            def _add(cands: list[tuple[Path, str, int]], grade: str) -> None:
                for c in cands:
                    if c != src_nid and c not in seen_targets:
                        seen_targets.add(c)
                        out_edges.append((c, grade))

            # 1. Qualified calls: `crate::helpers::run_git(...)`, `helpers::run_git(...)`, `MyType::run(...)`
            for m in qual_call_re.finditer(body):
                parts = [p for p in m.group(1).split("::") if p not in ("crate", "self", "super")]
                if len(parts) >= 2:
                    mod_tok, fn_tok = parts[-2], parts[-1]
                    real_mod = mod_imp.get(mod_tok, mod_tok)
                    cands = by_mod_fn.get((real_mod, fn_tok))
                    if cands:
                        _add(cands, "resolved" if len(cands) == 1 else "ambiguous")
                    elif fn_tok in by_name and len(by_name[fn_tok]) <= 3:
                        cands = by_name[fn_tok]
                        _add(cands, "resolved" if len(cands) == 1 else "ambiguous")

            # 2. Method calls: `self.helper(...)` / `obj.helper(...)` (covers split `impl` blocks)
            for m in method_call_re.finditer(body):
                meth = m.group(1)
                if meth in _RUST_KW or meth not in by_name:
                    continue
                same = by_file_fn.get((path, meth))
                if same:
                    _add(same, "resolved")
                elif len(by_name[meth]) <= 3:
                    cands = by_name[meth]
                    _add(cands, "resolved" if len(cands) == 1 else "ambiguous")

            # 3. Bare calls: `helper(...)` (same-file -> `use` import -> unique crate fn)
            for m in bare_call_re.finditer(body):
                callee = m.group(1)
                if callee in _RUST_KW:
                    continue
                same = by_file_fn.get((path, callee))
                if same:
                    _add(same, "resolved")
                    continue
                if callee in sym_imp:
                    mod_hint, orig_fn = sym_imp[callee]
                    cands = by_mod_fn.get((mod_hint, orig_fn)) or by_name.get(orig_fn)
                    if cands:
                        _add(cands, "resolved" if len(cands) == 1 else "ambiguous")
                        continue
                cands = by_name.get(callee)
                if cands and len(cands) == 1:
                    _add(cands, "resolved")

            edges[src_nid] = out_edges

    # BFS from all MCP tools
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


def _scan_parsed_rust_file(
    path: Path,
    clean_src: str,
    fns: list[_FnInfo],
    reach: dict[tuple[Path, str, int], tuple[bool, str, list[str]]],
) -> ScanResult:
    file_str = str(path)
    candidates: list[Candidate] = []
    for fn in fns:
        nid = (path, fn.name, fn.line)
        is_reachable, r_grade, r_chain = reach.get(nid, (fn.is_mcp_tool, "resolved" if fn.is_mcp_tool else "", []))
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
    parsed: list[tuple[Path, str, list[_FnInfo]]] = []
    errors: dict[Path, str] = {}
    by_path: dict[Path, tuple[str, list[_FnInfo]]] = {}

    for path in path_list:
        try:
            raw_src = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            errors[path] = str(e)
            continue
        clean_src = _strip_comments_preserve_lines(raw_src)
        enums = _extract_enums(clean_src)
        structs = _extract_structs(raw_src, clean_src)
        fns = _extract_functions(raw_src, clean_src, structs, enums)
        parsed.append((path, clean_src, fns))
        by_path[path] = (clean_src, fns)

    reach = _compute_rust_crate_reachability(parsed)

    results: list[tuple[Path, ScanResult]] = []
    for path in path_list:
        if path in errors:
            results.append((path, ScanResult(candidates=[], error=errors[path])))
        else:
            clean_src, fns = by_path[path]
            results.append((path, _scan_parsed_rust_file(path, clean_src, fns, reach)))
    return results
