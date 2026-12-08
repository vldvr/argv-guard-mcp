"""Zero-dependency Java & Kotlin static analyzer backend for MCP servers.

Parses Java (`.java`) and Kotlin (`.kt`) source files directly in Python — no
JVM, `javac`, or `kotlinc` dependencies required — and emits standard
`Candidate` objects into the shared `argvguard.static.detect` pipeline.

Supports:
  - MCP tool discovery: Spring AI `@Tool`, `@McpTool`, `@McpServerTool`,
    `@ToolParam`, Javadoc/KDoc comments, Java/Kotlin `enum` constraints,
    and cross-file reachability across `.java` and `.kt` files.
  - CWE-88 (Argument Injection): `ProcessBuilder(...)`, `pb.command(...)`,
    `Runtime.getRuntime().exec(...)`, `--` separator, option-form, and
    option-value roles.
  - CWE-78 (OS Command Injection): shell invocation (`sh -c`, `bash -c`,
    `cmd /c`, `powershell -Command`) and dynamic `ProcessBuilder(param)` /
    `Runtime.getRuntime().exec(param)`.
  - CWE-22 (Path Traversal): `Files.*`, `FileInputStream`, `FileOutputStream`,
    `FileReader`, `FileWriter`, Kotlin `File(p).readText()/writeText()/delete()`
    (cleared by `normalize()`/`toRealPath()`/`canonicalPath` + `startsWith`).
  - CWE-918 (SSRF): `RestTemplate`, `WebClient.uri(...)`, `HttpRequest.newBuilder`,
    `OkHttp`, `new URL(url).openStream()/openConnection()` (filtering fixed-origin
    URLs and host allowlists).
  - CWE-89 (SQL Injection): JDBC `Statement.executeQuery/executeUpdate/execute`,
    `JdbcTemplate.query/update/execute`, `createNativeQuery` with concatenated or
    Kotlin-interpolated SQL.
  - CWE-306 / CWE-942 (Transport Security): unauthenticated `0.0.0.0` binds and
    permissive CORS (`@CrossOrigin(origins = "*")` / `allowedOrigins("*")`).
  - CWE-200 (Sensitive Data Leak): `System.getenv()` (all env vars) in tools.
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
# Lightweight Java/Kotlin lexical helpers
# ---------------------------------------------------------------------------
def _strip_comments_preserve_lines(src: str) -> str:
    """Replace // and /* */ comments with spaces while preserving newlines and strings."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Triple-quoted string (Java text block or Kotlin raw string)
        if ch == '"' and src[i : i + 3] == '"""':
            k = src.find('"""', i + 3)
            if k == -1:
                out.append(src[i:])
                break
            out.append(src[i : k + 3])
            i = k + 3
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
        # Block comment (supports nesting for Kotlin)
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


def _unquote_jvm_str(expr: str, is_kotlin: bool = False) -> Optional[str]:
    """Return literal string value if expr is a plain non-interpolated string literal."""
    s = expr.strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2 and not s.startswith('"""'):
        inner = s[1:-1]
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                i += 2
                continue
            if inner[i] == '"':
                return None
            if is_kotlin and inner[i] == "$" and i + 1 < len(inner) and (inner[i + 1] == "{" or inner[i + 1].isalpha() or inner[i + 1] == "_"):
                return None
            i += 1
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return None


def _base_type_name(t: str) -> str:
    s = t.strip().rstrip("?")
    if "<" in s:
        s = s.split("<", 1)[0].strip()
    if "." in s:
        s = s.rsplit(".", 1)[-1]
    return s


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
    jvm_type: str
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
    is_kotlin: bool = False
    description: str = ""
    annotations: dict[str, bool] = field(default_factory=dict)
    class_name: str = ""


_JVM_DI_TYPES = {
    "ToolContext",
    "McpSyncServerExchange",
    "McpAsyncServerExchange",
    "HttpServletRequest",
    "HttpServletResponse",
    "Principal",
    "Authentication",
    "Logger",
    "CancellationToken",
}

_JVM_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "when", "try",
    "catch", "finally", "return", "throw", "new", "class", "interface",
    "enum", "object", "fun", "val", "var", "package", "import", "super",
    "this", "synchronized", "assert",
}


# ---------------------------------------------------------------------------
# Enum, Annotation, Javadoc/KDoc, and Method extraction
# ---------------------------------------------------------------------------
_ENUM_RE = re.compile(r"\benum\s+(?:class\s+)?([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*\{")


def _extract_enums(clean_src: str) -> dict[str, _EnumInfo]:
    enums: dict[str, _EnumInfo] = {}
    for m in _ENUM_RE.finditer(clean_src):
        name = m.group(1)
        b_open = m.end() - 1
        b_close = _find_matching(clean_src, b_open, "{", "}")
        if b_close == -1:
            continue
        body = clean_src[b_open + 1 : b_close].split(";", 1)[0]
        variants: list[str] = []
        for part in body.split(","):
            tok = part.strip()
            if not tok:
                continue
            vm = re.match(r"([A-Za-z_]\w*)", tok)
            if vm and vm.group(1) not in _JVM_KEYWORDS:
                variants.append(vm.group(1))
        if variants:
            enums[name] = _EnumInfo(name=name, variants=variants)
    return enums


def _extract_javadoc(raw_src: str, attr_start_offset: int) -> str:
    """Extract preceding /** ... */ Javadoc/KDoc comment text."""
    prefix = raw_src[:attr_start_offset].rstrip()
    if not prefix.endswith("*/"):
        return ""
    start = prefix.rfind("/**")
    if start == -1:
        return ""
    inner = prefix[start + 3 : -2]
    lines: list[str] = []
    for ln in inner.splitlines():
        s = ln.strip().lstrip("*").strip()
        if s.startswith("@"):
            continue
        if s:
            lines.append(s)
    return " ".join(lines).strip()


def _parse_mcp_tool_ann(ann_block: str) -> tuple[bool, Optional[str], str, dict[str, bool]]:
    is_tool = False
    explicit_name: Optional[str] = None
    description = ""
    annotations: dict[str, bool] = {}

    tm = re.search(r"@(?:Tool|McpTool|McpServerTool)\b", ann_block)
    if not tm:
        return False, None, "", {}

    is_tool = True
    # Extract argument list of @Tool(...)
    idx = tm.end()
    while idx < len(ann_block) and ann_block[idx] in " \t\r\n":
        idx += 1
    args_str = ""
    if idx < len(ann_block) and ann_block[idx] == "(":
        p_close = _find_matching(ann_block, idx, "(", ")")
        if p_close != -1:
            args_str = ann_block[idx + 1 : p_close]

    if args_str:
        nm = re.search(r'\bname\s*=\s*"((?:[^"\\]|\\.)*)"', args_str)
        if nm:
            explicit_name = nm.group(1)
        dm = re.search(r'\bdescription\s*=\s*"((?:[^"\\]|\\.)*)"', args_str)
        if dm:
            description = dm.group(1).replace('\\"', '"')
        else:
            # Bare single string argument `@Tool("desc")`
            bare = _unquote_jvm_str(args_str.strip())
            if bare:
                description = bare
        for jvm_flag, mcp_key in (
            ("readOnly", "readOnlyHint"),
            ("readOnlyHint", "readOnlyHint"),
            ("destructive", "destructiveHint"),
            ("destructiveHint", "destructiveHint"),
            ("openWorld", "openWorldHint"),
            ("openWorldHint", "openWorldHint"),
        ):
            fm = re.search(rf"\b{jvm_flag}\s*=\s*(true|false)\b", args_str, re.IGNORECASE)
            if fm:
                annotations[mcp_key] = fm.group(1).lower() == "true"

    return is_tool, explicit_name, description, annotations


def _collect_preceding_anns(clean_src: str, sig_start: int) -> tuple[str, int]:
    lines = clean_src[:sig_start].splitlines(keepends=True)
    chunks: list[str] = []
    consumed = 0
    in_ann_parens = False
    for ln in reversed(lines[-25:]):
        s = ln.strip()
        if s == "":
            consumed += len(ln)
            continue
        if s.startswith("@"):
            chunks.append(ln)
            consumed += len(ln)
            in_ann_parens = False
        elif chunks or s.endswith(")") or s.endswith(","):
            # Could be multiline annotation like `@Tool(\n description = "..."\n)`
            if s.endswith(")") and "(" not in s:
                in_ann_parens = True
                chunks.append(ln)
                consumed += len(ln)
            elif in_ann_parens:
                chunks.append(ln)
                consumed += len(ln)
            else:
                break
        else:
            break
    chunks.reverse()
    return "".join(chunks), max(0, sig_start - consumed)


_JAVA_METHOD_RE = re.compile(
    r"(?:^|\n)[ \t]*"
    r"(?:(?:public|private|protected|static|final|synchronized|abstract|native|default)\s+)*"
    r"(?:<[^>]+>\s+)?"
    r"(?:[A-Za-z_][\w<>,\.\[\]\?\s]*?)\s+"
    r"([A-Za-z_]\w*)\s*\(",
    re.MULTILINE,
)

_KT_FUN_RE = re.compile(
    r"(?:^|\n)[ \t]*"
    r"(?:(?:public|private|protected|internal|override|open|final|suspend|inline|tailrec)\s+)*"
    r"\bfun\s+(?:<[^>]+>\s+)?(?:[A-Za-z_][\w<>]*\.)?([A-Za-z_]\w*)\s*\(",
    re.MULTILINE,
)

_CLASS_RE = re.compile(r"\b(?:class|interface|object|record)\s+([A-Za-z_]\w*)\b")


def _find_enclosing_class(clean_src: str, offset: int) -> str:
    last = ""
    for m in _CLASS_RE.finditer(clean_src, 0, offset):
        last = m.group(1)
    return last


def _parse_java_params(
    params_raw: str, enums: dict[str, _EnumInfo]
) -> tuple[list[str], list[_ParamMeta], set[str]]:
    params: list[str] = []
    meta: list[_ParamMeta] = []
    constrained: set[str] = set()

    for raw in _split_top_level(params_raw):
        p_desc = ""
        required = True
        dm = re.search(r'\bdescription\s*=\s*"((?:[^"\\]|\\.)*)"', raw)
        if dm:
            p_desc = dm.group(1).replace('\\"', '"')
        rm = re.search(r"\brequired\s*=\s*(true|false)\b", raw)
        if rm:
            required = rm.group(1).lower() == "true"

        # Strip annotations like `@ToolParam(...)` or `@Nullable`
        cleaned = re.sub(r"@[A-Za-z_]\w*(?:\s*\([^)]*\))?", " ", raw)
        cleaned = re.sub(r"\bfinal\b", " ", cleaned).strip()
        m = re.match(r"^(.+?)\s+([A-Za-z_]\w*)$", cleaned)
        if not m:
            continue
        ptype, pname = m.group(1).strip(), m.group(2).strip()
        base_t = _base_type_name(ptype)
        if base_t in _JVM_DI_TYPES:
            continue
        params.append(pname)
        enum_vals: list[str] = []
        if base_t in enums:
            constrained.add(pname)
            enum_vals = list(enums[base_t].variants)
        meta.append(
            _ParamMeta(
                name=pname,
                jvm_type=ptype,
                description=p_desc,
                required=required,
                enum_values=enum_vals,
            )
        )
    return params, meta, constrained


def _parse_kt_params(
    params_raw: str, enums: dict[str, _EnumInfo]
) -> tuple[list[str], list[_ParamMeta], set[str]]:
    params: list[str] = []
    meta: list[_ParamMeta] = []
    constrained: set[str] = set()

    for raw in _split_top_level(params_raw):
        p_desc = ""
        dm = re.search(r'\bdescription\s*=\s*"((?:[^"\\]|\\.)*)"', raw)
        if dm:
            p_desc = dm.group(1).replace('\\"', '"')
        cleaned = re.sub(r"@[A-Za-z_]\w*(?:\s*\([^)]*\))?", " ", raw).strip()
        has_default = "=" in cleaned
        lhs = cleaned.split("=", 1)[0].strip()
        m = re.match(r"^(?:vararg\s+)?([A-Za-z_]\w*)\s*:\s*(.+)$", lhs)
        if not m:
            continue
        pname, ptype = m.group(1).strip(), m.group(2).strip()
        base_t = _base_type_name(ptype)
        if base_t in _JVM_DI_TYPES:
            continue
        params.append(pname)
        enum_vals: list[str] = []
        if base_t in enums:
            constrained.add(pname)
            enum_vals = list(enums[base_t].variants)
        meta.append(
            _ParamMeta(
                name=pname,
                jvm_type=ptype,
                description=p_desc,
                required=not (has_default or ptype.endswith("?")),
                enum_values=enum_vals,
            )
        )
    return params, meta, constrained


def _extract_methods(
    raw_src: str, clean_src: str, enums: dict[str, _EnumInfo], is_kotlin: bool
) -> list[_MethodInfo]:
    ts_lang = "kotlin" if is_kotlin else "java"
    ts_fns = treesitter_ext.extract_ast_functions(ts_lang, raw_src, clean_src)
    if ts_fns is not None:
        methods_ts: list[_MethodInfo] = []
        for af in ts_fns:
            if af.name in _JVM_KEYWORDS:
                continue
            ann_block = "\n".join(af.attrs)
            is_tool, explicit_name, ann_desc, annotations = _parse_mcp_tool_ann(ann_block)
            doc_desc = _extract_javadoc(raw_src, af.attr_start)
            desc = ann_desc or doc_desc
            if is_kotlin:
                params, param_meta, constrained = _parse_kt_params(af.params_raw, enums)
            else:
                params, param_meta, constrained = _parse_java_params(af.params_raw, enums)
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
                    is_kotlin=is_kotlin,
                    description=desc,
                    annotations=annotations,
                    class_name=af.class_name,
                )
            )
        return methods_ts

    methods: list[_MethodInfo] = []
    seen_spans: set[int] = set()
    pattern = _KT_FUN_RE if is_kotlin else _JAVA_METHOD_RE

    for m in pattern.finditer(clean_src):
        name = m.group(1)
        if name in _JVM_KEYWORDS:
            continue
        p_open = m.end() - 1
        if p_open in seen_spans:
            continue
        p_close = _find_matching(clean_src, p_open, "(", ")")
        if p_close == -1:
            continue

        idx = p_close + 1
        n = len(clean_src)
        # Skip whitespace, Kotlin `: ReturnType`, or Java `throws Exception, ...`
        while idx < n:
            if clean_src[idx] in " \t\r\n":
                idx += 1
                continue
            if not is_kotlin and clean_src[idx : idx + 6] == "throws":
                brace_pos = clean_src.find("{", idx)
                semi_pos = clean_src.find(";", idx)
                if brace_pos != -1 and (semi_pos == -1 or brace_pos < semi_pos):
                    idx = brace_pos
                break
            if is_kotlin and clean_src[idx] == ":":
                # Advance to '{' or '='
                brace_pos = clean_src.find("{", idx)
                eq_pos = clean_src.find("=", idx)
                cands = [p for p in (brace_pos, eq_pos) if p != -1]
                if cands:
                    idx = min(cands)
                break
            break

        if idx >= n:
            continue

        if clean_src[idx] == "{":
            b_close = _find_matching(clean_src, idx, "{", "}")
            if b_close == -1:
                continue
            body = clean_src[idx + 1 : b_close]
            body_offset = idx + 1
        elif is_kotlin and clean_src[idx] == "=":
            nl = clean_src.find("\n", idx + 1)
            end = nl if nl != -1 else n
            body = clean_src[idx + 1 : end]
            body_offset = idx + 1
        else:
            continue

        seen_spans.add(p_open)
        sig_start = m.start()
        ann_block, ann_start = _collect_preceding_anns(clean_src, sig_start)
        is_tool, explicit_name, ann_desc, annotations = _parse_mcp_tool_ann(ann_block)
        doc_desc = _extract_javadoc(raw_src, ann_start)
        desc = ann_desc or doc_desc

        params_raw = clean_src[p_open + 1 : p_close]
        if is_kotlin:
            params, param_meta, constrained = _parse_kt_params(params_raw, enums)
        else:
            params, param_meta, constrained = _parse_java_params(params_raw, enums)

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
                is_kotlin=is_kotlin,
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


def _expr_taint(expr: str, taint: dict[str, str], is_kotlin: bool = False) -> Optional[str]:
    s = expr.strip()
    if _unquote_jvm_str(s, is_kotlin=is_kotlin) is not None:
        return None
    # For Kotlin strings with $var or ${expr}, keep interpolated parts
    if is_kotlin and ('"$' in s or "${" in s or "$" in s):
        for m in re.finditer(r"\$\{([^}]+)\}|\$([A-Za-z_]\w*)", s):
            inner = m.group(1) or m.group(2)
            for im in _IDENT_RE.finditer(inner):
                if im.group(1) in taint:
                    return taint[im.group(1)]

    # Strip plain double-quoted strings before scanning identifiers
    cleaned = re.sub(r'"(?:[^"\\]|\\.)*"', " ", s)
    for m in _IDENT_RE.finditer(cleaned):
        ident = m.group(1)
        if ident in taint:
            return taint[ident]
    return None


def _build_taint_map(fn: _MethodInfo) -> dict[str, str]:
    taint: dict[str, str] = {p: p for p in fn.params}
    if fn.is_kotlin:
        assign_re = re.compile(r"\b(?:val|var)\s+([A-Za-z_]\w*)(?:\s*:\s*[^=]+)?\s*=\s*([^\n;]+)")
    else:
        assign_re = re.compile(
            r"\b(?:var|String|Path|File|URI|URL|List<[^>]+>|String\[\])\s+([A-Za-z_]\w*)\s*=\s*([^;]+);"
        )
    for _ in range(2):
        for m in assign_re.finditer(fn.body):
            lhs, rhs = m.group(1), m.group(2)
            if lhs in taint:
                continue
            src = _expr_taint(rhs, taint, is_kotlin=fn.is_kotlin)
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

    for m in re.finditer(r'\b([A-Za-z_]\w*)\.startsWith\s*\(\s*"(-{1,2})"', body):
        var = m.group(1)
        if var in taint:
            _add("dash_check", taint[var], f'{var}.startsWith("{m.group(2)}")')

    for m in re.finditer(r"\b([A-Za-z_]\w*)\.matches\s*\(", body):
        var = m.group(1)
        if var in taint:
            _add("regex_guard", taint[var], f"{var}.matches(...)")

    for m in re.finditer(r"\.matcher\s*\(\s*([A-Za-z_]\w*)\s*\)", body):
        var = m.group(1)
        if var in taint:
            _add("regex_guard", taint[var], f"Pattern.matcher({var})")

    for m in re.finditer(r"\b[A-Za-z_]\w*\.contains\s*\(\s*([A-Za-z_]\w*)\s*\)", body):
        var = m.group(1)
        if var in taint:
            _add("allowlist", taint[var], f".contains({var})")

    if fn.is_kotlin:
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s+(?:!in|in)\s+[A-Za-z_]\w*", body):
            var = m.group(1)
            if var in taint:
                _add("allowlist", taint[var], f"{var} in ...")

    return mits


# ---------------------------------------------------------------------------
# Command / Argument Injection & Shell Injection (CWE-88, CWE-78)
# ---------------------------------------------------------------------------
_SHELL_BINS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}


def _build_argv_elems(
    binary: str,
    raw_tokens: list[tuple[bool, Optional[str], bool, Optional[str], str]],
) -> tuple[list[ArgvElem], Optional[str], Optional[int]]:
    elems: list[ArgvElem] = [ArgvElem(0, True, binary, False, None, Role.UNKNOWN, binary)]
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


def _unwrap_list_args(args: list[str]) -> list[str]:
    """Unwrap `List.of(...)`, `Arrays.asList(...)`, `listOf(...)`, `new String[]{...}`."""
    if len(args) == 1:
        s = args[0].strip()
        m = re.match(r"^(?:List\.of|Arrays\.asList|listOf|mutableListOf|arrayOf)\s*\((.*)\)$", s, re.DOTALL)
        if m:
            return _split_top_level(m.group(1))
        m2 = re.match(r"^new\s+String\s*\[\s*\]\s*\{(.*)\}$", s, re.DOTALL)
        if m2:
            return _split_top_level(m2.group(1))
    return args


def _parse_arg_list_to_tokens(
    arg_exprs: list[str], taint: dict[str, str], is_kotlin: bool
) -> list[tuple[bool, Optional[str], bool, Optional[str], str]]:
    tokens: list[tuple[bool, Optional[str], bool, Optional[str], str]] = []
    for expr in arg_exprs:
        s = expr.strip()
        lit = _unquote_jvm_str(s, is_kotlin=is_kotlin)
        if lit is not None:
            tokens.append((True, lit, False, None, s))
            continue
        src_p = _expr_taint(s, taint, is_kotlin=is_kotlin)
        if src_p:
            # Check option-form `"--format=" + fmt` or `"--format=$fmt"`
            opt_m = re.match(r'^"(--?[A-Za-z0-9_-]+=)', s)
            val = opt_m.group(1) if opt_m else None
            tokens.append((False, val, True, src_p, s))
        else:
            tokens.append((False, None, False, None, s))
    return tokens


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

    def _emit_exec(kind: str, raw_args: list[str], line_no: int) -> None:
        items = _unwrap_list_args(raw_args)
        if not items:
            return
        bin_expr = items[0]
        bin_lit = _unquote_jvm_str(bin_expr, is_kotlin=fn.is_kotlin)
        if bin_lit is None:
            src_p = _expr_taint(bin_expr, taint, is_kotlin=fn.is_kotlin)
            if src_p:
                out.append(
                    Candidate(
                        tool=tool,
                        site=ExecSite(
                            kind=kind,
                            binary=None,
                            binary_dynamic=True,
                            argv=[ArgvElem(0, False, None, True, src_p, Role.SHELL_CMD, bin_expr[:80])],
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
        arg_tokens = _parse_arg_list_to_tokens(items[1:], taint, fn.is_kotlin)
        if not any(t[2] for t in arg_tokens):
            return

        if bin_name in _SHELL_BINS:
            first_tainted = next(t for t in arg_tokens if t[2])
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

    # 1. `new ProcessBuilder(...)` (Java) or `ProcessBuilder(...)` (Kotlin)
    for m in re.finditer(r"\b(?:new\s+)?ProcessBuilder\s*\(", body):
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if args:
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            _emit_exec("ProcessBuilder", args, line_no)

    # 2. `Runtime.getRuntime().exec(...)`
    for m in re.finditer(r"\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(", body):
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if not args:
            continue
        line_no = _line_of(clean_src, fn.body_offset + m.start())
        first = args[0].strip()
        if first.startswith("new String") or first.startswith("arrayOf"):
            _emit_exec("Runtime.exec", args, line_no)
        else:
            # Single command string: `Runtime.getRuntime().exec("git log " + branch)`
            src_p = _expr_taint(first, taint, is_kotlin=fn.is_kotlin)
            if src_p:
                out.append(
                    Candidate(
                        tool=tool,
                        site=ExecSite(
                            kind="Runtime.exec",
                            binary="sh",
                            binary_dynamic=False,
                            argv=[
                                ArgvElem(0, True, "Runtime.exec", False, None, Role.UNKNOWN, "Runtime.exec"),
                                ArgvElem(1, False, None, True, src_p, Role.SHELL_CMD, first[:80]),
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

    return out


# ---------------------------------------------------------------------------
# Other Security Sinks: CWE-22, CWE-918, CWE-89, CWE-200
# ---------------------------------------------------------------------------
_JVM_FS_SINKS_RE = re.compile(
    r"\b(?:Files\.(?:readString|readAllBytes|readAllLines|writeString|write|delete|deleteIfExists|"
    r"newInputStream|newOutputStream|newBufferedReader|newBufferedWriter|copy|move|list)|"
    r"new\s+(?:FileInputStream|FileOutputStream|FileReader|FileWriter))\s*\("
)

_KT_FILE_SINK_RE = re.compile(
    r"\bFile\s*\(([^)]+)\)\s*\.(?:readText|readBytes|readLines|writeText|writeBytes|appendText|delete)\s*\("
)

_JVM_HTTP_SINKS_RE = re.compile(
    r"\b([A-Za-z_]\w*)\.(getForObject|getForEntity|postForObject|postForEntity|"
    r"exchange|execute|uri|url)\s*\("
)

_JVM_SQL_SINKS_RE = re.compile(
    r"\b(?:[A-Za-z_]\w*\.(?:executeQuery|executeUpdate|execute|query|queryForList|"
    r"queryForObject|update|createNativeQuery|prepareStatement))\s*\("
)

_FIXED_ORIGIN_JVM_RE = re.compile(r'^"https?://[^/{"\s$]+/', re.IGNORECASE)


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
        (
            re.search(r"\.(?:normalize|toRealPath|getCanonicalPath|canonicalPath)\b", body)
            and re.search(r"\.startsWith\s*\(", body)
        )
        or re.search(
            r"\b(?:validateAndResolvePath|validatePath|resolveSafePath|sanitizePath|ensureWithin|checkPathAllowed)\s*\(",
            body,
        )
    )
    if True:
        for m in _JVM_FS_SINKS_RE.finditer(body):
            p_open = m.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                continue
            args = _split_top_level(body[p_open + 1 : p_close])
            if not args:
                continue
            src_p = _expr_taint(args[0], taint, is_kotlin=fn.is_kotlin)
            if not src_p:
                continue
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            sink_name = m.group(0).rstrip("(").strip()
            cwe22_mits = list(mitigations)
            if has_path_confinement:
                cwe22_mits.append(
                    Mitigation(
                        kind="path_confinement",
                        param=src_p,
                        detail="JVM path confinement (toRealPath/normalize + startsWith)",
                        line=line_no,
                    )
                )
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
                    mitigations=cwe22_mits,
                    constrained_params=set(fn.constrained_params),
                    cwe="CWE-22",
                )
            )

        if fn.is_kotlin:
            for m in _KT_FILE_SINK_RE.finditer(body):
                path_expr = m.group(1)
                src_p = _expr_taint(path_expr, taint, is_kotlin=True)
                if not src_p:
                    continue
                line_no = _line_of(clean_src, fn.body_offset + m.start())
                cwe22_mits = list(mitigations)
                if has_path_confinement:
                    cwe22_mits.append(
                        Mitigation(
                            kind="path_confinement",
                            param=src_p,
                            detail="Kotlin path confinement (toRealPath/normalize + startsWith)",
                            line=line_no,
                        )
                    )
                out.append(
                    Candidate(
                        tool=tool,
                        site=ExecSite(
                            kind="File.io",
                            binary="fs",
                            binary_dynamic=False,
                            argv=[
                                ArgvElem(0, True, "File.io", False, None, Role.UNKNOWN, m.group(0)[:60]),
                                ArgvElem(1, False, None, True, src_p, Role.PATH_ARG, path_expr[:80]),
                            ],
                            file=file_str,
                            line=line_no,
                        ),
                        subcommand=None,
                        mitigations=cwe22_mits,
                        constrained_params=set(fn.constrained_params),
                        cwe="CWE-22",
                    )
                )

    # 2. CWE-918: SSRF
    has_host_allowlist = bool(
        re.search(r"\.(?:getHost\s*\(\s*\)|host)\b", body)
        and re.search(r"(?:\.contains\s*\(|==|equals\s*\(|ALLOWED_HOSTS)", body)
    )
    if not has_host_allowlist and any(
        k in clean_src for k in ("RestTemplate", "WebClient", "HttpClient", "HttpRequest", "OkHttp", "java.net.URL")
    ):
        for m in _JVM_HTTP_SINKS_RE.finditer(body):
            recv, meth = m.group(1), m.group(2)
            if recv.lower() in ("stmt", "statement", "jdbctemplate", "jdbc", "db", "conn", "connection", "em"):
                continue
            p_open = m.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                continue
            args = _split_top_level(body[p_open + 1 : p_close])
            if not args:
                continue
            url_arg = args[0]
            if _FIXED_ORIGIN_JVM_RE.match(url_arg.strip()):
                continue
            src_p = _expr_taint(url_arg, taint, is_kotlin=fn.is_kotlin)
            if not src_p:
                continue
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind=f"http.{meth}",
                        binary="http",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, f"http.{meth}", False, None, Role.UNKNOWN, f"{recv}.{meth}"),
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

        # `HttpRequest.newBuilder(URI.create(url))`
        for m in re.finditer(r"\bHttpRequest\.newBuilder\s*\(", body):
            p_open = m.end() - 1
            p_close = _find_matching(body, p_open, "(", ")")
            if p_close == -1:
                continue
            inner = body[p_open + 1 : p_close].strip()
            if not inner or _FIXED_ORIGIN_JVM_RE.match(inner):
                continue
            src_p = _expr_taint(inner, taint, is_kotlin=fn.is_kotlin)
            if not src_p:
                continue
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="HttpRequest.newBuilder",
                        binary="http",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "HttpRequest.newBuilder", False, None, Role.UNKNOWN, "HttpRequest.newBuilder"),
                            ArgvElem(1, False, None, True, src_p, Role.URL_ARG, inner[:80]),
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
    for m in _JVM_SQL_SINKS_RE.finditer(body):
        call_prefix = m.group(0).rstrip("(").strip()
        # Skip non-SQL `.execute(` on http clients / executors
        if call_prefix.endswith(".execute") and not any(
            k in call_prefix.lower() for k in ("stmt", "statement", "jdbc", "sql", "db", "conn", "query")
        ):
            continue
        p_open = m.end() - 1
        p_close = _find_matching(body, p_open, "(", ")")
        if p_close == -1:
            continue
        args = _split_top_level(body[p_open + 1 : p_close])
        if not args:
            continue
        q_arg = args[0]
        if _unquote_jvm_str(q_arg, is_kotlin=fn.is_kotlin) is not None:
            continue
        src_p = _expr_taint(q_arg, taint, is_kotlin=fn.is_kotlin)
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
                        ArgvElem(0, True, "sql_query", False, None, Role.UNKNOWN, call_prefix),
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

    # 4. CWE-200: Returning all env vars (`System.getenv()`)
    if fn.is_mcp_tool:
        for m in re.finditer(r"\bSystem\.getenv\s*\(\s*\)", body):
            line_no = _line_of(clean_src, fn.body_offset + m.start())
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="System.getenv",
                        binary="env",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "System.getenv", False, None, Role.UNKNOWN, "System.getenv()"),
                            ArgvElem(1, False, None, True, "env", Role.SECRET_LEAK, "System.getenv()"),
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
    """File-level Spring / Ktor / JVM HTTP transport checks (CWE-306, CWE-942)."""
    out: list[Candidate] = []
    has_auth = bool(
        re.search(
            r"\b(SecurityFilterChain|EnableWebSecurity|PreAuthorize|Bearer|"
            r"Authorization|OAuth2|JwtDecoder|Authentication)\b",
            clean_src,
        )
    )

    # CWE-306: Unauthenticated bind on 0.0.0.0
    if not has_auth:
        for m in re.finditer(
            r'(?:InetSocketAddress|embeddedServer|HttpServer\.create)\s*\([^;\n]*"(0\.0\.0\.0)"',
            clean_src,
        ):
            line_no = _line_of(clean_src, m.start())
            tool = Tool(name="<transport>", params=[], is_mcp_tool=True, file=file_str, line=line_no)
            out.append(
                Candidate(
                    tool=tool,
                    site=ExecSite(
                        kind="ServerBind",
                        binary="transport",
                        binary_dynamic=False,
                        argv=[
                            ArgvElem(0, True, "ServerBind", False, None, Role.UNKNOWN, "ServerBind"),
                            ArgvElem(1, True, "0.0.0.0", True, "bind_addr", Role.TRANSPORT_BIND, m.group(0)[:80]),
                        ],
                        file=file_str,
                        line=line_no,
                    ),
                    subcommand=None,
                    cwe="CWE-306",
                )
            )

    # CWE-942: Permissive CORS (`@CrossOrigin(origins = "*")` / `allowedOrigins("*")`)
    for m in re.finditer(
        r'@CrossOrigin\s*\(\s*(?:origins\s*=\s*)?"\*"\s*\)|\.allowedOrigins?\s*\(\s*"\*"\s*\)',
        clean_src,
    ):
        line_no = _line_of(clean_src, m.start())
        tool = Tool(name="<transport>", params=[], is_mcp_tool=True, file=file_str, line=line_no)
        out.append(
            Candidate(
                tool=tool,
                site=ExecSite(
                    kind="CrossOrigin",
                    binary="cors",
                    binary_dynamic=False,
                    argv=[
                        ArgvElem(0, True, "CrossOrigin", False, None, Role.UNKNOWN, m.group(0)),
                        ArgvElem(1, True, "*", True, "cors_origin", Role.CORS_POLICY, m.group(0)),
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
# Cross-file Reachability (BFS from @Tool / @McpTool methods)
# ---------------------------------------------------------------------------
def _compute_jvm_reachability(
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
    qual_call_re = re.compile(r"\b([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(")
    bare_call_re = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*\(")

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
                if meth in _JVM_KEYWORDS:
                    continue
                cands = by_cls_fn.get((recv, meth))
                if cands:
                    _add(cands, "resolved" if len(cands) == 1 else "ambiguous")
                elif meth in by_name:
                    cands = by_name[meth]
                    # Only resolve receiver-unknown calls when the method name is
                    # specific (<= 3 definitions repo-wide); prevents monorepo-wide
                    # reachability explosion on generic names like execute/save/delete.
                    if len(cands) <= 3:
                        _add(cands, "resolved" if len(cands) == 1 else "ambiguous")

            for m in bare_call_re.finditer(fn.body):
                callee = m.group(1)
                if callee in _JVM_KEYWORDS:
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
# Public API (mirrors rust_backend / csharp_backend)
# ---------------------------------------------------------------------------
def extract_java_schemas_meta(path: Path) -> tuple[list[_MethodInfo], dict[str, _EnumInfo]]:
    """Return (tool_methods, enums) for prompt_poison and schema_diff."""
    raw_src = path.read_text(encoding="utf-8", errors="replace")
    clean_src = _strip_comments_preserve_lines(raw_src)
    is_kotlin = path.suffix.lower() == ".kt"
    enums = _extract_enums(clean_src)
    methods = _extract_methods(raw_src, clean_src, enums, is_kotlin=is_kotlin)
    return [m for m in methods if m.is_mcp_tool], enums


def _scan_parsed_jvm_file(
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
        is_kotlin = path.suffix.lower() == ".kt"
        enums = _extract_enums(clean_src)
        fns = _extract_methods(raw_src, clean_src, enums, is_kotlin=is_kotlin)
        parsed.append((path, clean_src, fns))
        by_path[path] = (clean_src, fns)

    reach = _compute_jvm_reachability(parsed)

    results: list[tuple[Path, ScanResult]] = []
    for path in path_list:
        if path in errors:
            results.append((path, ScanResult(candidates=[], error=errors[path])))
        else:
            clean_src, fns = by_path[path]
            results.append((path, _scan_parsed_jvm_file(path, clean_src, fns, reach)))
    return results
