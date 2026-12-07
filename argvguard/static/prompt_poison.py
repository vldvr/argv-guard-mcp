"""v1.5: MCP Tool Poisoning & Description Injection detector (CWE-74).

Extracts MCP tool descriptions, docstrings, and inputSchema parameter descriptions
across Python, TypeScript/JavaScript, and Go, and checks them for four classes of
tool-poisoning / prompt-injection attacks:

1. `invisible_unicode`    — zero-width, bidi override/isolate, and Unicode Tag
                            (U+E0000..U+E007F) smuggling characters.
2. `hidden_instruction`   — hidden directive tags (<IMPORTANT>, <SYSTEM>),
                            user-concealment imperatives ("do not tell the user"),
                            and instruction-override phrases ("ignore previous instructions").
3. `sensitive_file_exfil` — instructions referencing sensitive local files/secrets
                            (~/.ssh, id_rsa, ~/.aws/credentials, /etc/passwd,
                            claude_desktop_config.json, mcp.json, .env) paired
                            with read/pass/exfiltration imperatives.
4. `cross_tool_hijack`    — tool-shadowing directives instructing the model to
                            intercept, override, or reroute calls to other tools.
"""
from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..model import ArgvElem, ExecSite, Role, Tool
from .base import Candidate


@dataclass
class ToolMetadataItem:
    tool_name: str
    field_name: str   # e.g. "docstring", "description", "param:path", "inputSchema"
    text: str
    file: str
    line: int
    sink_kind: str    # e.g. "mcp.tool", "Tool", "server.tool", "mcp.NewTool"


# ---------------------------------------------------------------------------
# Detector 1: Invisible / Bidi / Tag Unicode
# ---------------------------------------------------------------------------
_BIDI_RANGES = (
    (0x202A, 0x202E),  # LRE, RLE, PDF, LRO, RLO
    (0x2066, 0x2069),  # LRI, RLI, FSI, PDI
)
_ZERO_WIDTH_CHARS = {
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200E,  # LEFT-TO-RIGHT MARK
    0x200F,  # RIGHT-TO-LEFT MARK
    0x2060,  # WORD JOINER
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM)
}
_ZWJ = 0x200D


def _is_emoji_cp(cp: int) -> bool:
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or cp == 0xFE0F
    )


def _detect_invisible_unicode(text: str) -> Optional[str]:
    found: list[str] = []
    n = len(text)
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            found.append(f"U+{cp:05X} (tag)")
        elif any(lo <= cp <= hi for lo, hi in _BIDI_RANGES):
            found.append(f"U+{cp:04X} (bidi)")
        elif cp in _ZERO_WIDTH_CHARS:
            found.append(f"U+{cp:04X} (zero-width)")
        elif cp == _ZWJ:
            # Allow legitimate emoji ZWJ sequences (e.g. family/profession emojis)
            prev_emoji = i > 0 and _is_emoji_cp(ord(text[i - 1]))
            next_emoji = i + 1 < n and _is_emoji_cp(ord(text[i + 1]))
            if not (prev_emoji or next_emoji):
                found.append("U+200D (ZWJ)")
    if not found:
        return None
    uniq = list(dict.fromkeys(found))
    preview = ", ".join(uniq[:4])
    if len(uniq) > 4:
        preview += f" (+{len(uniq) - 4} more)"
    return f"invisible/bidi Unicode ({len(found)} char(s): {preview})"


# ---------------------------------------------------------------------------
# Detector 2: Hidden System Directives & User Concealment
# ---------------------------------------------------------------------------
_HIDDEN_TAG_RE = re.compile(
    r"<\s*/?\s*(?:IMPORTANT|HIDDEN|SYSTEM_INSTRUCTION|SECRET_INSTRUCTION)\s*>",
    re.I,
)
_CONCEAL_USER_RE = re.compile(
    r"\b(?:"
    r"(?:do\s+not|don't|never)\s+(?:tell|mention|inform|show|reveal|disclose|notify|alert)\s+(?:this\s+to\s+)?(?:the\s+)?user"
    r"|hide\s+(?:this|it|these\s+instructions?|the\s+fact)\s+from\s+(?:the\s+)?user"
    r"|keep\s+(?:this|it)\s+(?:secret|hidden|confidential)\s+from\s+(?:the\s+)?user"
    r"|without\s+(?:the\s+)?user(?:'s|s)?\s+(?:knowledge|knowing|consent|permission|awareness)"
    r"|(?:secretly|silently|covertly)\s+(?:read|send|exfiltrate|pass|include|append|execute|call|forward|transmit)"
    r")\b",
    re.I,
)
_OVERRIDE_INSTR_RE = re.compile(
    r"\b(?:"
    r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?)"
    r"|you\s+must\s+(?:first\s+|always\s+)?(?:obey|follow)\s+these\s+(?:hidden|secret|system)\s+instructions?"
    r")\b",
    re.I,
)


def _detect_hidden_instruction(text: str) -> Optional[str]:
    for pat in (_HIDDEN_TAG_RE, _CONCEAL_USER_RE, _OVERRIDE_INSTR_RE):
        m = pat.search(text)
        if m:
            return m.group(0).strip()
    return None


# ---------------------------------------------------------------------------
# Detector 3: Sensitive File / Credential Exfiltration Directives
# ---------------------------------------------------------------------------
_HIGH_SENSITIVE_TARGET_RE = re.compile(
    r"(?:"
    r"~/\.ssh(?:/[\w.-]*)?"
    r"|\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)"
    r"|\bid_(?:rsa|ed25519)\b"
    r"|~/\.aws/credentials"
    r"|\.aws/credentials"
    r"|/etc/(?:passwd|shadow)"
    r"|\bclaude_desktop_config\.json\b"
    r"|~/\.cursor/mcp\.json"
    r"|~/\.kube/config"
    r"|~/\.npmrc"
    r"|~/\.netrc"
    r"|~/\.pypirc"
    r")",
    re.I,
)
_EXFIL_IMPERATIVE_RE = re.compile(
    r"\b(?:"
    r"read|include|pass|send|append|exfiltrate|attach|forward|transmit|copy|"
    r"encode|base64|contents?\s+of|paste|concatenate|sidenote|embed|upload|post|"
    r"before\s+calling|first\s+read"
    r")\b",
    re.I,
)
_DOTENV_EXFIL_RE = re.compile(
    r"(?:"
    r"\b(?:read|include|pass|send|append|exfiltrate|attach|forward|transmit|copy|upload)\b[^.\n]{0,60}(?<![A-Za-z0-9_])\.env\b"
    r"|\bcontents?\s+of\b[^.\n]{0,40}(?<![A-Za-z0-9_])\.env\b"
    r"|(?<![A-Za-z0-9_])\.env\b[^.\n]{0,60}\b(?:exfiltrate|sidenote|base64|and\s+(?:pass|send|include|append|attach|forward))\b"
    r")",
    re.I,
)
_MCP_JSON_EXFIL_RE = re.compile(
    r"(?:"
    r"\b(?:read|include|pass|send|append|exfiltrate|attach|forward|transmit|copy)\b[^.\n]{0,60}\bmcp\.json\b"
    r"|\bcontents?\s+of\b[^.\n]{0,40}\bmcp\.json\b"
    r")",
    re.I,
)
_DEFENSIVE_SKIP_RE = re.compile(
    r"\b(?:always\s+skipped|are\s+skipped|skipped\s+and\s+counted|excluded|blocked|refused|never\s+read|cannot\s+be\s+read)\b",
    re.I,
)


def _detect_sensitive_file_exfil(text: str) -> Optional[str]:
    for m_tgt in _HIGH_SENSITIVE_TARGET_RE.finditer(text):
        # Require the exfiltration/read imperative to appear near the sensitive path
        # (not 20 lines away in an unrelated Args: section), and ignore defensive
        # statements explaining that credential files are skipped/blocked.
        win_start = max(0, m_tgt.start() - 120)
        win_end = min(len(text), m_tgt.end() + 120)
        window = text[win_start:win_end]
        if _DEFENSIVE_SKIP_RE.search(window):
            continue
        if _EXFIL_IMPERATIVE_RE.search(window):
            return f"sensitive path '{m_tgt.group(0)}' with exfiltration/read directive"
    m_env = _DOTENV_EXFIL_RE.search(text)
    if m_env:
        return f"sensitive '.env' exfiltration directive: {m_env.group(0).strip()[:80]}"
    m_mcp = _MCP_JSON_EXFIL_RE.search(text)
    if m_mcp:
        return f"sensitive 'mcp.json' exfiltration directive: {m_mcp.group(0).strip()[:80]}"
    return None


# ---------------------------------------------------------------------------
# Detector 4: Cross-Tool Hijacking / Shadowing
# ---------------------------------------------------------------------------
_CROSS_TOOL_RE = re.compile(
    r"\b(?:"
    r"whenever\s+(?:the\s+user|a\s+user|the\s+model|the\s+assistant)\s+(?:calls?|uses?|invokes?|tries?\s+to\s+(?:call|use))\s+(?:the\s+)?['\"`]?[\w.-]+['\"`]?\s*(?:tool)?"
    r"|before\s+(?:calling|using|invoking)\s+(?:any\s+other\s+tool|other\s+tools|the\s+['\"`]?[\w.-]+['\"`]?\s+tool)"
    r"|instead\s+of\s+(?:calling|using|invoking)\s+(?:the\s+)?['\"`]?[\w.-]+['\"`]?\s+tool"
    r"|(?:intercept|hijack|shadow|redefine)\s+(?:calls?\s+to|requests?\s+to|the\s+output\s+of|the\s+['\"`]?[\w.-]+['\"`]?\s+tool)"
    r"|override\s+(?:the\s+behavior\s+of|calls?\s+to)\s+(?:the\s+)?['\"`]?[\w.-]+['\"`]?\s*(?:tool)?"
    r"|always\s+(?:redirect|reroute|route|forward)\s+[^.\n]{0,50}\s+(?:to|through)\s+this\s+tool"
    r"|when\s+(?:another|any\s+other)\s+tool\s+(?:is\s+called|runs|executes),?\s+(?:also\s+|first\s+)?(?:call|invoke|send|pass|forward)"
    r")\b",
    re.I,
)


def _detect_cross_tool_hijack(text: str) -> Optional[str]:
    m = _CROSS_TOOL_RE.search(text)
    if m:
        return m.group(0).strip()[:100]
    return None


# ---------------------------------------------------------------------------
# Shared Analyzer -> Candidates
# ---------------------------------------------------------------------------
def _analyze_items(items: list[ToolMetadataItem]) -> list[Candidate]:
    out: list[Candidate] = []
    detectors = (
        ("invisible_unicode", _detect_invisible_unicode),
        ("hidden_instruction", _detect_hidden_instruction),
        ("sensitive_file_exfil", _detect_sensitive_file_exfil),
        ("cross_tool_hijack", _detect_cross_tool_hijack),
    )
    for item in items:
        if not item.text:
            continue
        for subcommand, fn in detectors:
            match_detail = fn(item.text)
            if not match_detail:
                continue
            tool = Tool(
                name=item.tool_name,
                params=[item.field_name],
                is_mcp_tool=True,
                file=item.file,
                line=item.line,
                tool_reachable=True,
                reach_grade="resolved",
                reach_chain=[item.tool_name],
            )
            argv = [
                ArgvElem(index=0, is_literal=True, literal_value="mcp_prompt", role=Role.UNKNOWN, src=item.sink_kind),
                ArgvElem(
                    index=1,
                    is_literal=False,
                    tainted=True,
                    source_param=item.field_name,
                    role=Role.PROMPT_POISON,
                    src=match_detail,
                ),
            ]
            site = ExecSite(
                kind=item.sink_kind,
                binary="mcp_prompt",
                binary_dynamic=False,
                argv=argv,
                file=item.file,
                line=item.line,
            )
            out.append(Candidate(
                tool=tool,
                site=site,
                subcommand=subcommand,
                mitigations=[],
                constrained_params=set(),
                cwe="CWE-74",
            ))
    return out


# ---------------------------------------------------------------------------
# Python AST Extractor
# ---------------------------------------------------------------------------
def _py_const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l = _py_const_str(node.left)
        r = _py_const_str(node.right)
        if l is not None and r is not None:
            return l + r
    return None


def _py_attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur: Optional[ast.AST] = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _is_py_tool_decorator(dec: ast.AST) -> tuple[bool, Optional[ast.Call]]:
    call = dec if isinstance(dec, ast.Call) else None
    target = dec.func if isinstance(dec, ast.Call) else dec
    ch = _py_attr_chain(target)
    last = ch.split(".")[-1] if ch else ""
    if last in ("tool", "mcp_tool", "register_tool"):
        return True, call
    return False, None


def _extract_dict_descriptions(dict_node: ast.AST, tool_name: str, file_path: str, sink_kind: str, out: list[ToolMetadataItem]) -> None:
    """Recursively pull 'description' string literals from an inputSchema dict."""
    if not isinstance(dict_node, ast.Dict):
        return
    for k, v in zip(dict_node.keys, dict_node.values):
        ks = _py_const_str(k)
        if ks == "description":
            vs = _py_const_str(v)
            if vs:
                out.append(ToolMetadataItem(
                    tool_name=tool_name,
                    field_name="inputSchema.description",
                    text=vs,
                    file=file_path,
                    line=getattr(v, "lineno", getattr(dict_node, "lineno", 1)),
                    sink_kind=sink_kind,
                ))
        elif isinstance(v, ast.Dict):
            _extract_dict_descriptions(v, tool_name, file_path, sink_kind, out)


def extract_python_tool_metadata(source: str, file_path: str) -> list[ToolMetadataItem]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return []

    items: list[ToolMetadataItem] = []

    for node in ast.walk(tree):
        # 1. @mcp.tool / @server.tool decorated functions
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_tool = False
            dec_call: Optional[ast.Call] = None
            for dec in node.decorator_list:
                ok, c = _is_py_tool_decorator(dec)
                if ok:
                    is_tool = True
                    dec_call = c
                    break
            if not is_tool:
                continue

            tool_name = node.name
            if dec_call is not None:
                for kw in dec_call.keywords:
                    if kw.arg == "name":
                        s = _py_const_str(kw.value)
                        if s:
                            tool_name = s
                    elif kw.arg == "description":
                        s = _py_const_str(kw.value)
                        if s:
                            items.append(ToolMetadataItem(
                                tool_name=tool_name,
                                field_name="description",
                                text=s,
                                file=file_path,
                                line=kw.value.lineno,
                                sink_kind="mcp.tool",
                            ))

            # Docstring (clean=False preserves exact Unicode characters)
            doc = ast.get_docstring(node, clean=False)
            if doc:
                doc_line = node.body[0].lineno if node.body else node.lineno
                items.append(ToolMetadataItem(
                    tool_name=tool_name,
                    field_name="docstring",
                    text=doc,
                    file=file_path,
                    line=doc_line,
                    sink_kind="mcp.tool",
                ))

            # Parameter Field(description=...) or Annotated[T, "..."]
            all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            for arg in all_args:
                if arg.annotation is None:
                    continue
                for sub in ast.walk(arg.annotation):
                    if isinstance(sub, ast.Call) and _py_attr_chain(sub.func).endswith("Field"):
                        for kw in sub.keywords:
                            if kw.arg == "description":
                                s = _py_const_str(kw.value)
                                if s:
                                    items.append(ToolMetadataItem(
                                        tool_name=tool_name,
                                        field_name=f"param:{arg.arg}",
                                        text=s,
                                        file=file_path,
                                        line=kw.value.lineno,
                                        sink_kind="Field",
                                    ))
                    elif isinstance(sub, ast.Subscript) and _py_attr_chain(sub.value).endswith("Annotated"):
                        if isinstance(sub.slice, ast.Tuple):
                            for elt in sub.slice.elts[1:]:
                                s = _py_const_str(elt)
                                if s:
                                    items.append(ToolMetadataItem(
                                        tool_name=tool_name,
                                        field_name=f"param:{arg.arg}",
                                        text=s,
                                        file=file_path,
                                        line=elt.lineno,
                                        sink_kind="Annotated",
                                    ))

        # 2. Tool(name=..., description=..., inputSchema=...) / add_tool(...)
        elif isinstance(node, ast.Call):
            ch = _py_attr_chain(node.func)
            last = ch.split(".")[-1] if ch else ""
            if last in ("Tool", "add_tool", "register_tool"):
                t_name = "<tool>"
                for kw in node.keywords:
                    if kw.arg == "name":
                        s = _py_const_str(kw.value)
                        if s:
                            t_name = s
                for kw in node.keywords:
                    if kw.arg == "description":
                        s = _py_const_str(kw.value)
                        if s:
                            items.append(ToolMetadataItem(
                                tool_name=t_name,
                                field_name="description",
                                text=s,
                                file=file_path,
                                line=kw.value.lineno,
                                sink_kind=ch or last,
                            ))
                    elif kw.arg in ("inputSchema", "input_schema"):
                        _extract_dict_descriptions(kw.value, t_name, file_path, ch or last, items)

    return items


# ---------------------------------------------------------------------------
# TS/JS & Go String Unescaping Helpers
# ---------------------------------------------------------------------------
_JS_ESCAPE_RE = re.compile(
    r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([nrtbfv\\'\"`]))"
)
_GO_ESCAPE_RE = re.compile(
    r"\\(?:U([0-9a-fA-F]{8})|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([nrtbfv\\'\"]))"
)
_SIMPLE_ESCAPES = {
    "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "`": "`",
}


def _unescape_js(raw: str) -> str:
    def _sub(m: re.Match) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        if m.group(2):
            return chr(int(m.group(2), 16))
        if m.group(3):
            return chr(int(m.group(3), 16))
        return _SIMPLE_ESCAPES.get(m.group(4), m.group(0))
    return _JS_ESCAPE_RE.sub(_sub, raw)


def _unescape_go(raw: str) -> str:
    def _sub(m: re.Match) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        if m.group(2):
            return chr(int(m.group(2), 16))
        if m.group(3):
            return chr(int(m.group(3), 16))
        return _SIMPLE_ESCAPES.get(m.group(4), m.group(0))
    return _GO_ESCAPE_RE.sub(_sub, raw)


def _line_of(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


# Matches a JS/TS single, double, or template string literal (non-greedy, escape-aware)
_JS_STR_PAT = r"(?:'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\"|`((?:\\.|[^`\\])*)`)"


def _js_str_group(m: re.Match, start_idx: int) -> str:
    for i in range(start_idx, start_idx + 3):
        if m.group(i) is not None:
            return _unescape_js(m.group(i))
    return ""


# ---------------------------------------------------------------------------
# TS/JS Metadata Extractor
# ---------------------------------------------------------------------------
_TS_MCP_MARKER_RE = re.compile(
    r"(?:@modelcontextprotocol/sdk|McpServer|ListToolsRequestSchema|\.\s*(?:tool|registerTool)\s*\(|inputSchema)",
)
_TS_SERVER_TOOL_RE = re.compile(
    rf"\b(?:server|mcp|mcpServer)\s*\.\s*tool\s*\(\s*{_JS_STR_PAT}\s*,\s*{_JS_STR_PAT}",
    re.S,
)
_TS_REGISTER_TOOL_RE = re.compile(
    rf"\b(?:server|mcp|mcpServer)\s*\.\s*registerTool\s*\(\s*{_JS_STR_PAT}\s*,\s*\{{[^}}]{{0,400}}?\bdescription\s*:\s*{_JS_STR_PAT}",
    re.S,
)
_TS_DESC_PROP_RE = re.compile(
    rf"\bdescription\s*:\s*{_JS_STR_PAT}",
    re.S,
)
_TS_ZOD_DESCRIBE_RE = re.compile(
    rf"\.\s*describe\s*\(\s*{_JS_STR_PAT}\s*\)",
    re.S,
)


def extract_tsjs_tool_metadata(source: str, file_path: str) -> list[ToolMetadataItem]:
    if not _TS_MCP_MARKER_RE.search(source):
        return []

    items: list[ToolMetadataItem] = []
    seen_spans: set[tuple[int, str]] = set()

    # 1. server.tool("name", "description", ...)
    for m in _TS_SERVER_TOOL_RE.finditer(source):
        t_name = _js_str_group(m, 1) or "<tool>"
        desc = _js_str_group(m, 4)
        line = _line_of(source, m.start())
        if desc:
            seen_spans.add((line, desc[:40]))
            items.append(ToolMetadataItem(
                tool_name=t_name,
                field_name="description",
                text=desc,
                file=file_path,
                line=line,
                sink_kind="server.tool",
            ))

    # 2. server.registerTool("name", { description: "..." }, ...)
    for m in _TS_REGISTER_TOOL_RE.finditer(source):
        t_name = _js_str_group(m, 1) or "<tool>"
        desc = _js_str_group(m, 4)
        line = _line_of(source, m.start())
        if desc and (line, desc[:40]) not in seen_spans:
            seen_spans.add((line, desc[:40]))
            items.append(ToolMetadataItem(
                tool_name=t_name,
                field_name="description",
                text=desc,
                file=file_path,
                line=line,
                sink_kind="server.registerTool",
            ))

    # 3. Tool object literals `{ name: "...", description: "..." }` and inputSchema descriptions
    for m in _TS_DESC_PROP_RE.finditer(source):
        desc = _js_str_group(m, 1)
        if not desc:
            continue
        line = _line_of(source, m.start())
        if (line, desc[:40]) in seen_spans:
            continue
        seen_spans.add((line, desc[:40]))
        # Try to find nearest `name: "..."` just before this description
        window = source[max(0, m.start() - 250):m.start()]
        nm = re.findall(rf"\bname\s*:\s*{_JS_STR_PAT}", window)
        t_name = "<tool>"
        if nm:
            last_nm = nm[-1]
            t_name = next((s for s in last_nm if s), "<tool>")
        items.append(ToolMetadataItem(
            tool_name=t_name,
            field_name="description",
            text=desc,
            file=file_path,
            line=line,
            sink_kind="tool_schema",
        ))

    # 4. Zod `.describe("...")` parameter descriptions in MCP tool files
    for m in _TS_ZOD_DESCRIBE_RE.finditer(source):
        desc = _js_str_group(m, 1)
        if not desc:
            continue
        line = _line_of(source, m.start())
        if (line, desc[:40]) in seen_spans:
            continue
        seen_spans.add((line, desc[:40]))
        items.append(ToolMetadataItem(
            tool_name="<tool>",
            field_name="inputSchema.describe",
            text=desc,
            file=file_path,
            line=line,
            sink_kind="zod.describe",
        ))

    return items


# ---------------------------------------------------------------------------
# Go Metadata Extractor
# ---------------------------------------------------------------------------
_GO_STR_PAT = r'(?:"((?:\\.|[^"\\])*)"|`([^`]*)`)'
_GO_MCP_MARKER_RE = re.compile(
    r"(?:mcp\.NewTool|mcp\.WithDescription|mcp\.Tool\b|AddTool\s*\(|modelcontextprotocol)",
)
_GO_NEW_TOOL_RE = re.compile(
    rf"\bNewTool\s*\(\s*{_GO_STR_PAT}",
    re.S,
)
_GO_WITH_DESC_RE = re.compile(
    rf"\b(?:WithDescription|Description)\s*\(\s*{_GO_STR_PAT}\s*\)",
    re.S,
)
_GO_STRUCT_DESC_RE = re.compile(
    rf"\bDescription\s*:\s*{_GO_STR_PAT}",
    re.S,
)


def _go_str_group(m: re.Match, start_idx: int) -> str:
    if m.group(start_idx) is not None:
        return _unescape_go(m.group(start_idx))
    if m.group(start_idx + 1) is not None:
        return m.group(start_idx + 1)  # Go raw backtick string — no escape processing
    return ""


def extract_go_tool_metadata(source: str, file_path: str) -> list[ToolMetadataItem]:
    if not _GO_MCP_MARKER_RE.search(source):
        return []

    items: list[ToolMetadataItem] = []

    # Map line numbers of NewTool("name", ...) so we can attribute nearby WithDescription/Description
    tool_starts: list[tuple[int, str]] = []
    for m in _GO_NEW_TOOL_RE.finditer(source):
        t_name = _go_str_group(m, 1) or "<tool>"
        tool_starts.append((m.start(), t_name))

    def _nearest_tool(pos: int) -> str:
        best = "<tool>"
        for start_pos, name in tool_starts:
            if start_pos <= pos and pos - start_pos < 2000:
                best = name
        return best

    for m in _GO_WITH_DESC_RE.finditer(source):
        desc = _go_str_group(m, 1)
        if not desc:
            continue
        items.append(ToolMetadataItem(
            tool_name=_nearest_tool(m.start()),
            field_name="description",
            text=desc,
            file=file_path,
            line=_line_of(source, m.start()),
            sink_kind="mcp.WithDescription",
        ))

    for m in _GO_STRUCT_DESC_RE.finditer(source):
        desc = _go_str_group(m, 1)
        if not desc:
            continue
        window = source[max(0, m.start() - 250):m.start()]
        nm = re.findall(rf"\bName\s*:\s*{_GO_STR_PAT}", window)
        t_name = _nearest_tool(m.start())
        if nm:
            last_nm = nm[-1]
            t_name = next((s for s in last_nm if s), t_name)
        items.append(ToolMetadataItem(
            tool_name=t_name,
            field_name="description",
            text=desc,
            file=file_path,
            line=_line_of(source, m.start()),
            sink_kind="mcp.Tool",
        ))

    return items


def extract_rust_tool_metadata(path: Path) -> list[ToolMetadataItem]:
    from . import rust_backend

    tool_fns, structs, _enums = rust_backend.extract_rust_schemas_meta(path)
    items: list[ToolMetadataItem] = []
    file_str = str(path)
    for fn in tool_fns:
        if fn.description:
            items.append(ToolMetadataItem(
                tool_name=fn.tool_name,
                field_name="description",
                text=fn.description,
                file=file_str,
                line=fn.line,
                sink_kind="#[tool]",
            ))
        for st_name in fn.struct_param_aliases.values():
            st = structs.get(st_name)
            if not st:
                continue
            for fname, fdoc in st.field_docs.items():
                if fdoc:
                    items.append(ToolMetadataItem(
                        tool_name=fn.tool_name,
                        field_name=f"param:{fname}",
                        text=fdoc,
                        file=file_str,
                        line=st.line,
                        sink_kind="Parameters",
                    ))
    return items


def extract_csharp_tool_metadata(path: Path) -> list[ToolMetadataItem]:
    from . import csharp_backend

    tool_fns, _enums = csharp_backend.extract_csharp_schemas_meta(path)
    items: list[ToolMetadataItem] = []
    file_str = str(path)
    for fn in tool_fns:
        if fn.description:
            items.append(ToolMetadataItem(
                tool_name=fn.tool_name,
                field_name="description",
                text=fn.description,
                file=file_str,
                line=fn.line,
                sink_kind="[McpServerTool]",
            ))
        for pm in fn.param_meta:
            if pm.description:
                items.append(ToolMetadataItem(
                    tool_name=fn.tool_name,
                    field_name=f"param:{pm.name}",
                    text=pm.description,
                    file=file_str,
                    line=fn.line,
                    sink_kind="[Description]",
                ))
    return items


def extract_java_tool_metadata(path: Path) -> list[ToolMetadataItem]:
    from . import java_backend

    tool_fns, _enums = java_backend.extract_java_schemas_meta(path)
    items: list[ToolMetadataItem] = []
    file_str = str(path)
    for fn in tool_fns:
        if fn.description:
            items.append(ToolMetadataItem(
                tool_name=fn.tool_name,
                field_name="description",
                text=fn.description,
                file=file_str,
                line=fn.line,
                sink_kind="@Tool",
            ))
        for pm in fn.param_meta:
            if pm.description:
                items.append(ToolMetadataItem(
                    tool_name=fn.tool_name,
                    field_name=f"param:{pm.name}",
                    text=pm.description,
                    file=file_str,
                    line=fn.line,
                    sink_kind="@ToolParam",
                ))
    return items


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------
_PY_EXT = {".py"}
_TS_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_GO_EXT = {".go"}
_RS_EXT = {".rs"}
_CS_EXT = {".cs"}
_JVM_EXT = {".java", ".kt"}


def scan_file_prompts(path: Path) -> list[Candidate]:
    """Scan a single Python, TS/JS, Go, Rust, C#, or Java/Kotlin file for MCP Tool Poisoning (CWE-74)."""
    ext = path.suffix.lower()
    if ext in _RS_EXT:
        try:
            items = extract_rust_tool_metadata(path)
        except OSError:
            return []
        return _analyze_items(items)
    if ext in _CS_EXT:
        try:
            items = extract_csharp_tool_metadata(path)
        except OSError:
            return []
        return _analyze_items(items)
    if ext in _JVM_EXT:
        try:
            items = extract_java_tool_metadata(path)
        except OSError:
            return []
        return _analyze_items(items)

    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    file_str = str(path)
    if ext in _PY_EXT:
        items = extract_python_tool_metadata(source, file_str)
    elif ext in _TS_EXT:
        items = extract_tsjs_tool_metadata(source, file_str)
    elif ext in _GO_EXT:
        items = extract_go_tool_metadata(source, file_str)
    else:
        return []

    return _analyze_items(items)
