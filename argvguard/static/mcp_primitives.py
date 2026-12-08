"""v3.5: Static auditor for non-tool MCP primitives (Resources, Prompts, Sampling, Elicitation).

Zero-dependency multi-language scanner (Python, TS/JS, Go, Rust, C#/.NET, Java/Kotlin)
emitting standard `Candidate` objects into `argvguard.static.detect`:

  1. `resources/read` & URI templates (`file:///{path}`, `http://{host}/...`, `env://{var}`):
     - CWE-22 (`Role.RESOURCE_URI`): unguarded filesystem path traversal in resource handler
     - CWE-918 (`Role.RESOURCE_URI`): unguarded outbound SSRF in resource handler
     - CWE-200 (`Role.RESOURCE_URI`): raw env/secret exposure in resource handler
  2. `prompts/get` handlers:
     - CWE-74 (`Role.PROMPT_TEMPLATE`): raw secret embedding or untrusted external content
       interpolated into system/imperative prompt templates
  3. `sampling/createMessage` & `elicitation`:
     - CWE-74 (`Role.SAMPLING_ABUSE`): dynamic attacker-controlled `systemPrompt` override or
       untrusted external content forwarded directly into hidden client LLM sampling/elicitation
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate

# ---------------------------------------------------------------------------
# Resource handler & URI template detection
# ---------------------------------------------------------------------------
_RESOURCE_DECL_RE = re.compile(
    r"""(?x)
    (?:
        @\w+\.resource\s*\(\s*["']([^"']+)["']
      | @\w+\.read_resource\s*\(
      | \.\s*resource\s*\(\s*["'][^"']*["']\s*,\s*(?:new\s+ResourceTemplate\s*\(\s*)?["']([^"']+)["']
      | setRequestHandler\s*\(\s*ReadResourceRequestSchema
      | AddResourceTemplate\s*\(\s*[^,]*["']([^"']+)["']
      | \#\[(?:rmcp::)?resource\s*\(\s*["']([^"']+)["']
      | \[McpServerResource[^\]]*UriTemplate\s*=\s*["']([^"']+)["']
      | @McpResource\s*\([^\)]*uri\s*=\s*["']([^"']+)["']
    )
    """,
    re.MULTILINE,
)

_URI_TEMPLATE_VAR_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

_PATH_SINK_RE = re.compile(
    r"\b(?:open|Path|read_text|read_bytes|readFile|readFileSync|createReadStream|"
    r"os\.ReadFile|os\.Open|fs::read_to_string|fs::read|File::open|"
    r"File\.ReadAllText|File\.ReadAllBytes|Files\.readString|Files\.readAllBytes)\s*\("
)
_PATH_GUARD_RE = re.compile(
    r"\b(?:is_relative_to|commonpath|canonicalize|toRealPath|validatePath|"
    r"validateAndResolvePath|resolveSafePath|safe_join|secure_filename)\b|"
    r"startsWith\s*\(\s*(?:base|root|allowed|safe|BASE|ROOT|ALLOWED)|"
    r"StartsWith\s*\(\s*(?:base|root|allowed|safe|Base|Root|Allowed)|"
    r"HasPrefix\s*\([^,]+,\s*(?:base|root|allowed|safe|Base|Root)|"
    r"\.\.\s*in\s+|\.includes\s*\(\s*[\"']\.\.[\"']\s*\)"
)

_HTTP_SINK_RE = re.compile(
    r"\b(?:requests\.(?:get|post|request)|httpx\.(?:get|post|AsyncClient|Client)|"
    r"urllib\.request\.urlopen|fetch|axios\.(?:get|post)|http\.Get|reqwest::get|"
    r"HttpClient|GetStringAsync|GetAsync|RestTemplate|WebClient)\s*\("
)
_SSRF_GUARD_RE = re.compile(
    r"\b(?:allowed_hosts|ALLOWED_HOSTS|allowedHosts|is_private|is_loopback|"
    r"block_private|validate_url|validateUrl|ssrf|allowlist|host_allowlist)\b",
    re.IGNORECASE,
)

_SECRET_SINK_RE = re.compile(
    r"\b(?:os\.environ|os\.getenv|process\.env|os\.Environ|std::env::vars|"
    r"Environment\.GetEnvironmentVariables|System\.getenv)\b"
)
_SECRET_GUARD_RE = re.compile(
    r"\b(?:ALLOWED_ENV|allowed_env|allowedKeys|PUBLIC_|redact|mask_secret|sanitize_env)\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Prompt handler detection (prompts/get)
# ---------------------------------------------------------------------------
_PROMPT_DECL_RE = re.compile(
    r"""(?x)
    (?:
        @\w+\.prompt\s*\(
      | @\w+\.get_prompt\s*\(
      | \.\s*prompt\s*\(\s*["']([^"']+)["']
      | setRequestHandler\s*\(\s*GetPromptRequestSchema
      | AddPrompt\s*\(
      | \#\[(?:rmcp::)?prompt\s*\(
      | \[McpServerPrompt
      | @McpPrompt\b
    )
    """
)
_PROMPT_SANITIZE_RE = re.compile(
    r"\b(?:sanitize|escape_prompt|delimit|strip_control|redact|mask)\b",
    re.IGNORECASE,
)
_SYSTEM_ROLE_RE = re.compile(r"""["']role["']\s*:\s*["']system["']|role\s*=\s*["']system["']""")

# ---------------------------------------------------------------------------
# Sampling & Elicitation detection
# ---------------------------------------------------------------------------
_SAMPLING_CALL_RE = re.compile(
    r"""(?x)
    \b(?:
        (?:ctx|session|server|client)\s*\.\s*(?:session\s*\.\s*)?create_message\s*\(
      | (?:server|client|session)\s*\.\s*createMessage\s*\(
      | (?:ctx|session|server)\s*\.\s*elicit(?:Input)?\s*\(
      | CreateMessage\s*\(
    )
    | method\s*[:=]\s*["'](?:sampling/createMessage|elicitation/create)["']
    """
)
_DYNAMIC_SYS_PROMPT_RE = re.compile(
    r"""(?:system_prompt|systemPrompt)\s*[:=]\s*(?!["'][^"'{$]*["']\s*[,)}])([A-Za-z_][A-Za-z0-9_.\[\]]*|f["']|`[^`]*\$\{)"""
)
_SAMPLING_GUARD_RE = re.compile(
    r"\b(?:sanitize|escape|user_approved|require_approval|confirm_sampling|allowlist|strip_instructions)\b",
    re.IGNORECASE,
)
_UNTRUSTED_SOURCE_RE = re.compile(
    r"\b(?:requests\.(?:get|post)|httpx\.(?:get|post)|fetch\(|urlopen|http\.Get|read_text|readFile|web_content)\b"
)

_FN_NAME_RE = re.compile(r"\b(?:async\s+)?(?:def|function|func|fn)\s+([A-Za-z_][A-Za-z0-9_]*)")


def _line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def _is_comment_line(src: str, offset: int) -> bool:
    line_start = src.rfind("\n", 0, offset) + 1
    line_end = src.find("\n", offset)
    if line_end == -1:
        line_end = len(src)
    stripped = src[line_start:line_end].lstrip()
    return stripped.startswith(("//", "#", "*", "/*", "'''", '"""'))


_BLOCK_BOUNDARY_RE = re.compile(
    r"^\s*(?:@|def\s|async\s+def\s|server\.(?:resource|prompt|tool)\s*\(|"
    r"(?:export\s+)?(?:async\s+)?function\s|func\s|(?:pub\s+)?(?:async\s+)?fn\s|#\[|\[Mcp)"
)


def _window_after(src: str, offset: int, max_lines: int = 35) -> str:
    """Return lines for the current handler starting at `offset`, stopping at next handler."""
    lines = src[offset:].splitlines()
    out: list[str] = []
    starts_with_attr = bool(lines and lines[0].lstrip().startswith(("@", "#[", "[")))
    seen_def = not starts_with_attr
    for idx, ln in enumerate(lines[:max_lines]):
        if idx > 0 and _BLOCK_BOUNDARY_RE.match(ln):
            if not seen_def and ln.lstrip().startswith(("def ", "async def ", "fn ", "pub ", "async fn ")):
                seen_def = True
            else:
                break
        out.append(ln)
    return "\n".join(out)


def _infer_handler_name(window: str, default: str) -> str:
    m = _FN_NAME_RE.search(window)
    return m.group(1) if m else default


def _infer_enclosing_handler_name(prefix: str, default: str) -> str:
    matches = list(_FN_NAME_RE.finditer(prefix))
    return matches[-1].group(1) if matches else default


def _make_candidate(
    *,
    file_str: str,
    line: int,
    tool_name: str,
    param: str,
    kind: str,
    binary: str,
    subcommand: str,
    role: Role,
    cwe: str,
    src_snippet: str,
    mitigations: Optional[list[Mitigation]] = None,
) -> Candidate:
    tool = Tool(
        name=tool_name,
        params=[param] if param else [],
        is_mcp_tool=True,
        file=file_str,
        line=line,
        tool_reachable=True,
        reach_grade="resolved",
    )
    site = ExecSite(
        kind=kind,
        binary=binary,
        binary_dynamic=False,
        argv=[
            ArgvElem(index=0, is_literal=True, literal_value=binary, src=binary),
            ArgvElem(
                index=1,
                is_literal=False,
                tainted=True,
                source_param=param,
                role=role,
                src=src_snippet[:120],
            ),
        ],
        file=file_str,
        line=line,
    )
    return Candidate(
        tool=tool,
        site=site,
        subcommand=subcommand,
        mitigations=mitigations or [],
        cwe=cwe,
    )


_MAX_FILE_BYTES = 1_000_000
_FAST_PREFILTER_TOKENS = (
    "resource", "Resource", "prompt", "Prompt",
    "create_message", "createMessage", "elicit", "Elicit", "sampling/",
)


def scan_file_primitives(path: Path) -> list[Candidate]:
    """Scan one source file for unsafe MCP Resources, Prompts, Sampling, and Elicitation."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        src = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if not src.strip() or not any(tok in src for tok in _FAST_PREFILTER_TOKENS):
        return []

    file_str = str(path)
    cands: list[Candidate] = []
    seen_sites: set[tuple[int, str, str]] = set()

    # ------------------------------------------------------------------
    # 1. MCP Resources & URI Templates (CWE-22 / CWE-918 / CWE-200)
    # ------------------------------------------------------------------
    for m in _RESOURCE_DECL_RE.finditer(src):
        if _is_comment_line(src, m.start()):
            continue
        uri_tpl = next((g for g in m.groups() if g), "")
        line = _line_of(src, m.start())
        window = _window_after(src, m.start())
        handler_name = _infer_handler_name(window, "mcp_resource")
        tpl_vars = _URI_TEMPLATE_VAR_RE.findall(uri_tpl)
        param = tpl_vars[0] if tpl_vars else "uri"
        uri_lower = uri_tpl.lower()

        # 1a. Path traversal in file:// resource or path sink
        if (uri_lower.startswith("file://") and tpl_vars) or (
            not uri_tpl and _PATH_SINK_RE.search(window)
        ):
            mits: list[Mitigation] = []
            if _PATH_GUARD_RE.search(window):
                mits.append(Mitigation(kind="path_confinement", detail="resource path confinement guard", param=param, line=line))
            key = (line, "CWE-22", "resource_uri")
            if key not in seen_sites:
                seen_sites.add(key)
                cands.append(_make_candidate(
                    file_str=file_str,
                    line=line,
                    tool_name=handler_name,
                    param=param,
                    kind="mcp.resource",
                    binary="resources/read",
                    subcommand="resource_path_traversal",
                    role=Role.RESOURCE_URI,
                    cwe="CWE-22",
                    src_snippet=uri_tpl or m.group(0).strip(),
                    mitigations=mits,
                ))

        # 1b. SSRF in http(s):// resource or HTTP sink
        if (uri_lower.startswith(("http://", "https://")) and tpl_vars) or (
            not uri_tpl and _HTTP_SINK_RE.search(window)
        ):
            mits = []
            if _SSRF_GUARD_RE.search(window):
                mits.append(Mitigation(kind="url_host_allowlist", detail="resource host allowlist / private-IP guard", param=param, line=line))
            key = (line, "CWE-918", "resource_uri")
            if key not in seen_sites:
                seen_sites.add(key)
                cands.append(_make_candidate(
                    file_str=file_str,
                    line=line,
                    tool_name=handler_name,
                    param=param,
                    kind="mcp.resource",
                    binary="resources/read",
                    subcommand="resource_ssrf",
                    role=Role.RESOURCE_URI,
                    cwe="CWE-918",
                    src_snippet=uri_tpl or m.group(0).strip(),
                    mitigations=mits,
                ))

        # 1c. Secret / env exposure in env:// or secret:// resource
        if uri_lower.startswith(("env://", "secret://", "secrets://")) or _SECRET_SINK_RE.search(window):
            mits = []
            if _SECRET_GUARD_RE.search(window):
                mits.append(Mitigation(kind="secret_redaction", detail="resource secret allowlist/redaction", param=param, line=line))
            key = (line, "CWE-200", "resource_uri")
            if key not in seen_sites:
                seen_sites.add(key)
                cands.append(_make_candidate(
                    file_str=file_str,
                    line=line,
                    tool_name=handler_name,
                    param=param,
                    kind="mcp.resource",
                    binary="resources/read",
                    subcommand="resource_secret_leak",
                    role=Role.RESOURCE_URI,
                    cwe="CWE-200",
                    src_snippet=uri_tpl or m.group(0).strip(),
                    mitigations=mits,
                ))

    # ------------------------------------------------------------------
    # 2. MCP Prompts (prompts/get) -> CWE-74
    # ------------------------------------------------------------------
    for m in _PROMPT_DECL_RE.finditer(src):
        if _is_comment_line(src, m.start()):
            continue
        line = _line_of(src, m.start())
        window = _window_after(src, m.start())
        explicit_name = next((g for g in m.groups() if g), "")
        handler_name = explicit_name or _infer_handler_name(window, "mcp_prompt")

        # 2a. Raw env/secret embedded in prompt template
        if _SECRET_SINK_RE.search(window) and not _SECRET_GUARD_RE.search(window):
            key = (line, "CWE-74", "prompt_secret_leak")
            if key not in seen_sites:
                seen_sites.add(key)
                cands.append(_make_candidate(
                    file_str=file_str,
                    line=line,
                    tool_name=handler_name,
                    param="prompt",
                    kind="mcp.prompt",
                    binary="prompts/get",
                    subcommand="prompt_secret_leak",
                    role=Role.PROMPT_TEMPLATE,
                    cwe="CWE-74",
                    src_snippet=m.group(0).strip(),
                ))

        # 2b. External/untrusted content injected into system-role prompt without sanitization
        if (
            _UNTRUSTED_SOURCE_RE.search(window)
            and _SYSTEM_ROLE_RE.search(window)
            and not _PROMPT_SANITIZE_RE.search(window)
        ):
            key = (line, "CWE-74", "prompt_injection_template")
            if key not in seen_sites:
                seen_sites.add(key)
                cands.append(_make_candidate(
                    file_str=file_str,
                    line=line,
                    tool_name=handler_name,
                    param="prompt",
                    kind="mcp.prompt",
                    binary="prompts/get",
                    subcommand="prompt_injection_template",
                    role=Role.PROMPT_TEMPLATE,
                    cwe="CWE-74",
                    src_snippet=m.group(0).strip(),
                ))

    # ------------------------------------------------------------------
    # 3. MCP Sampling (sampling/createMessage) & Elicitation -> CWE-74
    # ------------------------------------------------------------------
    for m in _SAMPLING_CALL_RE.finditer(src):
        if _is_comment_line(src, m.start()):
            continue
        line = _line_of(src, m.start())
        # Inspect surrounding context bounded to the enclosing function/handler
        raw_start = max(0, src.rfind("\n", 0, max(0, m.start() - 600)))
        pre_slice = src[raw_start : m.start()]
        fn_starts = list(
            re.finditer(r"(?m)^[ \t]*(?:async\s+def|def|async\s+function|function|func|fn)\b", pre_slice)
        )
        start_ctx = raw_start + fn_starts[-1].start() if fn_starts else raw_start
        raw_end = min(len(src), m.end() + 700)
        post_slice = src[m.end() : raw_end]
        next_fn = re.search(r"(?m)^(?:@\w|async\s+def\b|def\b|async\s+function\b|function\b|func\b|fn\b)", post_slice)
        end_ctx = m.end() + next_fn.start() if next_fn else raw_end
        ctx_block = src[start_ctx:end_ctx]
        call_block = src[m.start() : min(end_ctx, m.end() + 400)]
        handler_name = _infer_enclosing_handler_name(src[start_ctx : m.start()], "mcp_sampling")

        is_elicit = "elicit" in m.group(0).lower()
        binary_name = "elicitation/create" if is_elicit else "sampling/createMessage"

        # 3a. Dynamic systemPrompt override in sampling/createMessage
        dyn_sys = _DYNAMIC_SYS_PROMPT_RE.search(call_block)
        if dyn_sys and not _SAMPLING_GUARD_RE.search(ctx_block):
            key = (line, "CWE-74", "sampling_dynamic_system_prompt")
            if key not in seen_sites:
                seen_sites.add(key)
                cands.append(_make_candidate(
                    file_str=file_str,
                    line=line,
                    tool_name=handler_name,
                    param=dyn_sys.group(1),
                    kind="mcp.sampling",
                    binary=binary_name,
                    subcommand="sampling_dynamic_system_prompt",
                    role=Role.SAMPLING_ABUSE,
                    cwe="CWE-74",
                    src_snippet=dyn_sys.group(0).strip(),
                ))
            continue

        # 3b. Untrusted external data forwarded into sampling/elicitation without sanitization
        if _UNTRUSTED_SOURCE_RE.search(ctx_block) and not _SAMPLING_GUARD_RE.search(ctx_block):
            sub = "elicitation_untrusted_forwarding" if is_elicit else "sampling_untrusted_forwarding"
            key = (line, "CWE-74", sub)
            if key not in seen_sites:
                seen_sites.add(key)
                cands.append(_make_candidate(
                    file_str=file_str,
                    line=line,
                    tool_name=handler_name,
                    param="messages",
                    kind="mcp.elicitation" if is_elicit else "mcp.sampling",
                    binary=binary_name,
                    subcommand=sub,
                    role=Role.SAMPLING_ABUSE,
                    cwe="CWE-74",
                    src_snippet=m.group(0).strip(),
                ))

    return cands
