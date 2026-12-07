"""SARIF 2.1.0 report renderer for GitHub Code Scanning and CI pipelines.

Built on top of json_report.build_report so deduplication, severity ordering,
reachability metadata, and review buckets stay identical across JSON and SARIF.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional

from .. import __version__
from ..static.base import Candidate
from . import fix_suggest
from . import json_report

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFO_URI = "https://github.com/vldvr/argv-guard-mcp"
RULES_DOC_URI = f"{INFO_URI}/blob/main/docs/rules.md"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_SEVERITY_TO_SCORE = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.5",
    "low": "3.0",
}

_RULES = {
    "positional": {
        "id": "argv-guard/cwe-88/positional",
        "name": "ArgvInjectionPositional",
        "shortDescription": {
            "text": "Argument injection via unguarded positional CLI argument (CWE-88)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value reaches a subprocess argv list as a bare "
                "positional token without an option-stopping separator ('--') or "
                "leading-dash validation. An attacker can pass a value starting "
                "with '-' to inject dangerous CLI options."
            ),
        },
        "help": {
            "text": (
                "Insert '--' before user-controlled positional arguments (when "
                "supported by the binary) or reject values starting with '-'."
            ),
            "markdown": (
                "Insert `--` before user-controlled positional arguments (when "
                "supported by the binary) or reject values whose first character is `-`."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-88", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.0",
        },
    },
    "option_value": {
        "id": "argv-guard/cwe-88/option-value",
        "name": "ArgvInjectionOptionValue",
        "shortDescription": {
            "text": "Tainted value passed to dangerous CLI option (CWE-88)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value is passed directly as the argument of a "
                "dangerous CLI option (for example, arbitrary file read/write, "
                "SSRF target, or external program execution)."
            ),
        },
        "help": {
            "text": (
                "Remove the dangerous option or strictly validate/restrict the "
                "value before passing it to the subprocess."
            ),
            "markdown": (
                "Remove the dangerous option or strictly validate and restrict "
                "the value before passing it to the subprocess."
            ),
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-88", "mcp"],
            "precision": "medium",
            "problem.severity": "warning",
            "security-severity": "6.5",
        },
    },
    "option_form": {
        "id": "argv-guard/cwe-88/option-form",
        "name": "ArgvInjectionOptionForm",
        "shortDescription": {
            "text": "Tainted value spliced into dangerous CLI option form (CWE-88)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value is interpolated directly into a "
                "dangerous CLI flag (such as '--output=<value>')."
            ),
        },
        "help": {
            "text": (
                "Do not interpolate untrusted tool parameters into dangerous CLI "
                "option flags; validate against an allowlist or remove the option."
            ),
            "markdown": (
                "Do not interpolate untrusted tool parameters into dangerous CLI "
                "option flags; validate against an allowlist or remove the option."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-88", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "7.5",
        },
    },
    "shell_cmd": {
        "id": "argv-guard/cwe-78/shell-injection",
        "name": "CommandInjectionShell",
        "shortDescription": {
            "text": "OS command injection via shell invocation or string interpolation (CWE-78)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value flows into a shell-executed command "
                "(such as subprocess with shell=True, os.system, child_process.exec, "
                "or sh -c) without safe quoting or an allowlist."
            ),
        },
        "help": {
            "text": (
                "Pass an argv array with shell=False (Python) or execFile/spawn "
                "without shell: true (Node.js) instead of invoking a shell."
            ),
            "markdown": (
                "Pass an argument list with `shell=False` (Python) or `execFile`/`spawn` "
                "without `shell: true` (Node.js) instead of invoking a shell."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-78", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "9.0",
        },
    },
    "path_arg": {
        "id": "argv-guard/cwe-22/path-traversal",
        "name": "PathTraversal",
        "shortDescription": {
            "text": "Path traversal via unvalidated filesystem path parameter (CWE-22)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled value reaches a filesystem read, write, or delete "
                "operation without path confinement against an allowed base directory."
            ),
        },
        "help": {
            "text": (
                "Resolve the target path against an allowed base directory and verify "
                "containment before accessing the filesystem."
            ),
            "markdown": (
                "Resolve the target path against an allowed base directory and verify "
                "containment (e.g. `resolved.is_relative_to(base)` or `path.resolve`)."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-22", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "7.5",
        },
    },
    "url_arg": {
        "id": "argv-guard/cwe-918/ssrf",
        "name": "ServerSideRequestForgery",
        "shortDescription": {
            "text": "Server-Side Request Forgery (SSRF) via unvalidated URL parameter (CWE-918)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled URL or host reaches an outbound HTTP client without "
                "an explicit host allowlist or private/loopback IP blocking."
            ),
        },
        "help": {
            "text": (
                "Restrict outbound requests to an explicit hostname allowlist or block "
                "private, loopback, and link-local IP addresses."
            ),
            "markdown": (
                "Restrict outbound requests to an explicit hostname allowlist or block "
                "private, loopback, and link-local IP addresses."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-918", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "7.5",
        },
    },
    "secret_leak": {
        "id": "argv-guard/cwe-200/sensitive-data-leak",
        "name": "SensitiveDataLeak",
        "shortDescription": {
            "text": "Sensitive environment or credential data returned by MCP tool (CWE-200)",
        },
        "fullDescription": {
            "text": (
                "An MCP tool handler returns raw environment variables, credentials, "
                "or sensitive files to the model/client across a trust boundary without redaction."
            ),
        },
        "help": {
            "text": (
                "Expose only an explicit allowlist of non-sensitive fields and redact "
                "secrets before returning tool output."
            ),
            "markdown": (
                "Expose only an explicit allowlist of non-sensitive fields and redact "
                "secrets before returning tool output."
            ),
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-200", "mcp"],
            "precision": "high",
            "problem.severity": "warning",
            "security-severity": "6.5",
        },
    },
    "error_leak": {
        "id": "argv-guard/cwe-209/error-info-leak",
        "name": "ErrorInfoLeak",
        "shortDescription": {
            "text": "Raw stack trace or internal error details returned by MCP tool (CWE-209)",
        },
        "fullDescription": {
            "text": (
                "An MCP tool handler returns a raw traceback or exception stack to the "
                "client/model, exposing internal paths, implementation details, or secrets."
            ),
        },
        "help": {
            "text": (
                "Log full tracebacks server-side and return a generic, sanitized error "
                "message from the MCP tool."
            ),
            "markdown": (
                "Log full tracebacks server-side and return a generic, sanitized error "
                "message from the MCP tool."
            ),
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-209", "mcp"],
            "precision": "medium",
            "problem.severity": "warning",
            "security-severity": "5.0",
        },
    },
    "transport_bind": {
        "id": "argv-guard/cwe-306/transport-auth",
        "name": "UnauthenticatedTransportExposure",
        "shortDescription": {
            "text": "Unauthenticated MCP HTTP/SSE network exposure or weak Bearer auth (CWE-306)",
        },
        "fullDescription": {
            "text": (
                "An MCP HTTP/SSE server binds to all network interfaces (0.0.0.0 / ::) without "
                "authentication middleware, or validates Bearer/OAuth headers using a weak check."
            ),
        },
        "help": {
            "text": (
                "Bind local MCP servers to 127.0.0.1/localhost or enforce strong OAuth/Bearer "
                "token verification on every request."
            ),
            "markdown": (
                "Bind local MCP servers to `127.0.0.1` / `localhost` or enforce strong OAuth/Bearer "
                "token verification on every request."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-306", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.1",
        },
    },
    "origin_policy": {
        "id": "argv-guard/cwe-346/dns-rebinding-origin",
        "name": "MissingOriginHostValidation",
        "shortDescription": {
            "text": "MCP HTTP/SSE server missing Origin/Host validation / DNS rebinding protection (CWE-346)",
        },
        "fullDescription": {
            "text": (
                "An MCP HTTP or SSE server exposes tool execution over HTTP without validating "
                "Origin/Host headers or with DNS rebinding protection disabled, allowing cross-site "
                "requests from arbitrary browser tabs to invoke local MCP tools."
            ),
        },
        "help": {
            "text": (
                "Enable DNS rebinding protection and validate Origin and Host headers against "
                "an explicit allowlist."
            ),
            "markdown": (
                "Enable DNS rebinding protection (`enable_dns_rebinding_protection=True` / "
                "`TrustedHostMiddleware`) and validate `Origin` and `Host` headers."
            ),
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-346", "mcp"],
            "precision": "medium",
            "problem.severity": "warning",
            "security-severity": "7.1",
        },
    },
    "cors_policy": {
        "id": "argv-guard/cwe-942/permissive-cors",
        "name": "PermissiveCORSPolicy",
        "shortDescription": {
            "text": "Overly permissive CORS policy on MCP HTTP/SSE server (CWE-942)",
        },
        "fullDescription": {
            "text": (
                "An MCP HTTP/SSE server configures Access-Control-Allow-Origin '*' (especially with "
                "credentials/cookies enabled) or unconditionally reflects the request Origin header."
            ),
        },
        "help": {
            "text": (
                "Use an explicit origin allowlist and never combine wildcard CORS with credentials."
            ),
            "markdown": (
                "Replace `Access-Control-Allow-Origin: *` / reflected `Origin` with an explicit "
                "origin allowlist and never combine wildcard CORS with `allow_credentials=True`."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-942", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "7.5",
        },
    },
    "sql_query": {
        "id": "argv-guard/cwe-89/sql-injection",
        "name": "SQLInjectionOrReadOnlyBypass",
        "shortDescription": {
            "text": "SQL injection or bypassable read_only SQL guard (CWE-89)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled parameter is interpolated into a SQL statement without "
                "parameterization or identifier quoting, or a read_only guard relies on a "
                "bypassable regex filter / incomplete query_type check."
            ),
        },
        "help": {
            "text": (
                "Use parameterized SQL queries, quote dynamic identifiers safely, and enforce "
                "read-only mode via DB transactions or a real SQL AST parser."
            ),
            "markdown": (
                "Use parameterized SQL queries (`%s`/`?`/`$1`), quote dynamic identifiers safely, "
                "and enforce read-only mode at the DB transaction layer or with a real SQL parser."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-89", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.8",
        },
    },
    "nosql_query": {
        "id": "argv-guard/cwe-943/nosql-cypher-injection",
        "name": "NoSQLOrCypherInjection",
        "shortDescription": {
            "text": "NoSQL or Cypher query injection via unvalidated tool parameter (CWE-943)",
        },
        "fullDescription": {
            "text": (
                "A tool-controlled parameter is interpolated into a Cypher query or passed as an "
                "unsanitized MongoDB filter/pipeline allowing operator injection."
            ),
        },
        "help": {
            "text": (
                "Pass user values as bound query parameters in Cypher and sanitize '$'-prefixed "
                "operators in MongoDB filters."
            ),
            "markdown": (
                "Pass user values as bound query parameters in Cypher (`$param`) and strip or "
                "reject untrusted `$`-prefixed operators in MongoDB filters."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-943", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.2",
        },
    },
    "prompt_poison": {
        "id": "argv-guard/cwe-74/tool-poisoning",
        "name": "McpToolPoisoning",
        "shortDescription": {
            "text": "MCP tool poisoning or hidden prompt injection in tool metadata (CWE-74)",
        },
        "fullDescription": {
            "text": (
                "An MCP tool docstring, description, or inputSchema field contains "
                "hidden prompt-injection instructions, invisible/bidi Unicode characters, "
                "sensitive file exfiltration directives (~/.ssh, .env, credentials), or "
                "cross-tool hijacking/shadowing instructions."
            ),
        },
        "help": {
            "text": (
                "Remove hidden instructions, invisible/bidi Unicode characters, sensitive "
                "file exfiltration directives, and cross-tool shadowing rules from MCP "
                "tool metadata."
            ),
            "markdown": (
                "Remove hidden instructions, invisible/bidi Unicode characters, sensitive "
                "file exfiltration directives (`~/.ssh`, `.env`, credentials), and "
                "cross-tool shadowing rules from MCP tool descriptions and `inputSchema`."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-74", "mcp", "ai-security"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.5",
        },
    },
    "resource_uri": {
        "id": "argv-guard/cwe-22/resource-uri",
        "name": "McpResourceUriSink",
        "shortDescription": {
            "text": "Unsafe MCP resources/read or URI template sink (CWE-22 / CWE-918 / CWE-200)",
        },
        "fullDescription": {
            "text": (
                "An MCP resource handler or URI template interpolates caller-controlled template "
                "variables into a filesystem path, outbound URL, or secret source without confinement "
                "or allowlist validation."
            ),
        },
        "help": {
            "text": (
                "Resolve and confine resource paths within a fixed base directory, validate outbound "
                "hosts against an allowlist, and avoid exposing raw secrets via MCP resources."
            ),
            "markdown": (
                "Resolve and confine resource paths within a fixed base directory, validate outbound "
                "hosts against an allowlist, and avoid exposing raw secrets via MCP resources."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-22", "external/cwe/cwe-918", "mcp"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.0",
        },
    },
    "prompt_template": {
        "id": "argv-guard/cwe-74/prompt-template",
        "name": "McpPromptTemplateInjection",
        "shortDescription": {
            "text": "MCP prompts/get template injection or system prompt leak (CWE-74)",
        },
        "fullDescription": {
            "text": (
                "An MCP prompt handler directly interpolates untrusted external content or exposes "
                "sensitive secrets/system instructions inside a returned prompt template."
            ),
        },
        "help": {
            "text": (
                "Delimit and sanitize untrusted arguments in MCP prompt templates and never embed "
                "secrets or raw environment variables in prompt messages."
            ),
            "markdown": (
                "Delimit and sanitize untrusted arguments in MCP prompt templates and never embed "
                "secrets or raw environment variables in prompt messages."
            ),
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-74", "mcp", "ai-security"],
            "precision": "medium",
            "problem.severity": "warning",
            "security-severity": "7.0",
        },
    },
    "sampling_abuse": {
        "id": "argv-guard/cwe-74/sampling-abuse",
        "name": "McpSamplingElicitationAbuse",
        "shortDescription": {
            "text": "Unsafe MCP sampling/createMessage or elicitation forwarding (CWE-74)",
        },
        "fullDescription": {
            "text": (
                "An MCP server forwards untrusted user or external data directly into "
                "sampling/createMessage or elicitation requests (potentially overriding systemPrompt "
                "or triggering hidden LLM calls on the client)."
            ),
        },
        "help": {
            "text": (
                "Treat external data passed to sampling/createMessage or elicitation as untrusted, "
                "avoid dynamic systemPrompt overrides, and require explicit user confirmation."
            ),
            "markdown": (
                "Treat external data passed to `sampling/createMessage` or `elicitation` as untrusted, "
                "avoid dynamic `systemPrompt` overrides, and require explicit user confirmation."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-74", "mcp", "ai-security"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.0",
        },
    },
    "oauth_token_passthrough": {
        "id": "argv-guard/cwe-863/oauth-token-passthrough",
        "name": "McpOAuthTokenPassthrough",
        "shortDescription": {
            "text": "MCP OAuth 2.1 token passthrough anti-pattern (CWE-863)",
        },
        "fullDescription": {
            "text": (
                "The MCP server forwards the incoming client Authorization Bearer token directly "
                "to a third-party upstream API, violating the MCP Authorization specification."
            ),
        },
        "help": {
            "text": (
                "Never forward the client's MCP access token to upstream APIs; mint or exchange a "
                "separate downstream token scoped to the target service."
            ),
            "markdown": (
                "Never forward the client's MCP access token to upstream APIs; mint or exchange a "
                "separate downstream token scoped to the target service."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-863", "mcp", "oauth"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.5",
        },
    },
    "oauth_missing_audience": {
        "id": "argv-guard/cwe-287/oauth-missing-audience",
        "name": "McpOAuthMissingAudience",
        "shortDescription": {
            "text": "MCP OAuth 2.1 missing audience / resource indicator validation (CWE-287)",
        },
        "fullDescription": {
            "text": (
                "JWT/OAuth token verification disables or omits audience (`aud` / RFC 8707 `resource` "
                "indicator) validation, enabling confused-deputy token replay across MCP servers."
            ),
        },
        "help": {
            "text": (
                "Enforce strict `aud` / `resource` indicator validation matching this MCP server's "
                "canonical resource URI."
            ),
            "markdown": (
                "Enforce strict `aud` / `resource` indicator validation matching this MCP server's "
                "canonical resource URI."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-287", "mcp", "oauth"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "8.0",
        },
    },
    "oauth_weak_pkce": {
        "id": "argv-guard/cwe-287/oauth-weak-pkce",
        "name": "McpOAuthWeakPkce",
        "shortDescription": {
            "text": "MCP OAuth 2.1 weak or disabled PKCE (CWE-287)",
        },
        "fullDescription": {
            "text": (
                "OAuth 2.1 configuration disables PKCE or allows the insecure `plain` "
                "code_challenge_method instead of requiring `S256`."
            ),
        },
        "help": {
            "text": "Require PKCE with `code_challenge_method = 'S256'` per OAuth 2.1 / MCP Auth spec.",
            "markdown": "Require PKCE with `code_challenge_method = 'S256'` per OAuth 2.1 / MCP Auth spec.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-287", "mcp", "oauth"],
            "precision": "high",
            "problem.severity": "error",
            "security-severity": "7.5",
        },
    },
    "oauth_missing_www_auth": {
        "id": "argv-guard/cwe-306/oauth-missing-www-authenticate",
        "name": "McpOAuthMissingWwwAuthenticate",
        "shortDescription": {
            "text": "MCP OAuth 2.1 missing WWW-Authenticate / protected resource metadata (CWE-306)",
        },
        "fullDescription": {
            "text": (
                "An authenticated MCP HTTP/SSE endpoint rejects unauthorized requests with 401 "
                "without returning a `WWW-Authenticate` Bearer challenge pointing to "
                "`/.well-known/oauth-protected-resource` metadata."
            ),
        },
        "help": {
            "text": (
                "Return `WWW-Authenticate: Bearer resource_metadata=\"...\"` on HTTP 401 responses "
                "and serve `/.well-known/oauth-protected-resource`."
            ),
            "markdown": (
                "Return `WWW-Authenticate: Bearer resource_metadata=\"...\"` on HTTP 401 responses "
                "and serve `/.well-known/oauth-protected-resource`."
            ),
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-306", "mcp", "oauth"],
            "precision": "medium",
            "problem.severity": "warning",
            "security-severity": "5.5",
        },
    },
}

_CANONICAL_RULE_ORDER = (
    "positional",
    "option_value",
    "option_form",
    "shell_cmd",
    "path_arg",
    "url_arg",
    "secret_leak",
    "error_leak",
    "transport_bind",
    "origin_policy",
    "cors_policy",
    "sql_query",
    "nosql_query",
    "prompt_poison",
    "resource_uri",
    "prompt_template",
    "sampling_abuse",
    "oauth_token_passthrough",
    "oauth_missing_audience",
    "oauth_weak_pkce",
    "oauth_missing_www_auth",
)


def _rule_anchor(rule_id: str) -> str:
    """GitHub Markdown heading anchor for a rule ID like 'argv-guard/cwe-88/positional'."""
    return rule_id.lower().replace("/", "")


def _rule_with_help_uri(rule: dict) -> dict:
    out = dict(rule)
    out["helpUri"] = f"{RULES_DOC_URI}#{_rule_anchor(rule['id'])}"
    return out


def list_rules() -> list[dict]:
    """Return all canonical SARIF rule definitions in stable order with helpUri."""
    return [_rule_with_help_uri(_RULES[k]) for k in _CANONICAL_RULE_ORDER]


def _split_exec_site(exec_site: str) -> tuple[str, int]:
    """Split 'path/to/file.py:42' into ('path/to/file.py', 42)."""
    file_part, sep, line_part = exec_site.rpartition(":")
    if sep and line_part.isdigit():
        return file_part, max(1, int(line_part))
    return exec_site, 1


def _relative_uri(file_path: str, root: Optional[str]) -> str:
    """Normalize a file path to a relative POSIX URI suitable for SARIF."""
    p = Path(file_path)
    if root is not None:
        base = Path(root)
        if base.is_file():
            base = base.parent
        try:
            rel = p.resolve().relative_to(base.resolve())
            return rel.as_posix()
        except (ValueError, OSError):
            pass
    uri = p.as_posix()
    while uri.startswith("./"):
        uri = uri[2:]
    return uri.lstrip("/") if p.is_absolute() and root is not None else uri


def _fingerprint(uri: str, d: dict) -> str:
    cwe = d.get("cwe", "CWE-88")
    parts = [
        uri,
        str(d.get("tool") or ""),
        str(d.get("param") or ""),
        str(d.get("binary") or ""),
        str(d.get("subcommand") or ""),
        str(d.get("role") or ""),
    ]
    if cwe != "CWE-88":
        parts.append(str(cwe))
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def _format_message(d: dict) -> str:
    cwe = d.get("cwe", "CWE-88")
    param = d.get("param") or "<unknown>"
    opts = ", ".join(d.get("dangerous_options") or [])
    msg = ""
    if cwe == "CWE-78":
        msg = (
            f"Command injection ({cwe}) in '{d['tool']}': "
            f"parameter '{param}' reaches shell sink '{opts or d['binary']}'. "
            f"Fix: {d['suggested_fix']}"
        )
    elif cwe == "CWE-22":
        msg = (
            f"Path traversal ({cwe}) in '{d['tool']}': "
            f"parameter '{param}' reaches filesystem sink '{opts or d['binary']}' ({d['effect']}). "
            f"Fix: {d['suggested_fix']}"
        )
    elif cwe == "CWE-918":
        msg = (
            f"SSRF ({cwe}) in '{d['tool']}': "
            f"parameter '{param}' controls outbound request target in '{opts or d['binary']}'. "
            f"Fix: {d['suggested_fix']}"
        )
    elif cwe in ("CWE-200", "CWE-209"):
        label = "Error info leak" if cwe == "CWE-209" else "Sensitive data leak"
        msg = (
            f"{label} ({cwe}) in '{d['tool']}': "
            f"'{param}' flows into tool output via '{opts or d['binary']}'. "
            f"Fix: {d['suggested_fix']}"
        )
    elif cwe in ("CWE-306", "CWE-346", "CWE-942"):
        labels = {
            "CWE-306": "Unauthenticated transport exposure",
            "CWE-346": "Missing Origin/Host validation",
            "CWE-942": "Permissive CORS policy",
        }
        msg = (
            f"{labels[cwe]} ({cwe}) in '{d['tool']}': "
            f"'{param}' at '{opts or d['binary']}'. "
            f"Fix: {d['suggested_fix']}"
        )
    elif cwe in ("CWE-89", "CWE-943"):
        label = "NoSQL/Cypher injection" if cwe == "CWE-943" else "SQL injection / read_only bypass"
        msg = (
            f"{label} ({cwe}) in '{d['tool']}': "
            f"parameter '{param}' reaches database sink '{opts or d['binary']}'. "
            f"Fix: {d['suggested_fix']}"
        )
    elif cwe in ("CWE-287", "CWE-863"):
        label = "MCP OAuth 2.1 token passthrough" if cwe == "CWE-863" else "MCP OAuth 2.1 authentication flaw"
        msg = (
            f"{label} ({cwe}) in '{d['tool']}': "
            f"detected '{d.get('subcommand') or d.get('role')}' at '{opts or d['binary']}'. "
            f"Fix: {d['suggested_fix']}"
        )
    elif cwe == "CWE-74":
        msg = (
            f"Tool poisoning ({cwe}) in '{d['tool']}' ({param}): "
            f"detected '{d.get('subcommand') or opts or 'prompt_poison'}' in MCP tool metadata. "
            f"Fix: {d['suggested_fix']}"
        )
    else:
        sub = f" {d['subcommand']}" if d.get("subcommand") else ""
        msg = (
            f"Argument injection ({cwe}) in '{d['tool']}': "
            f"parameter '{param}' reaches '{d['binary']}{sub}' as {d['role']}. "
            f"Dangerous options: {opts} ({d['effect']}). "
            f"Fix: {d['suggested_fix']}"
        )
    dyn = d.get("dynamic")
    if isinstance(dyn, dict) and dyn.get("status") == "confirmed":
        msg += f" [PoC confirmed via {dyn.get('method', 'sandbox')}]"
    return msg


def build_sarif_from_report(report: dict, root: Optional[str] = None) -> dict:
    """Build a SARIF 2.1.0 log dict from an already-built JSON report dict."""
    analyzed = int(report.get("analyzed", 0))
    failed = int(report.get("failed", 0))
    results: list[dict] = []
    used_roles: set[str] = set()

    for d in report.get("findings") or []:
        role = d.get("role", "positional")
        if role not in _RULES:
            role = "positional"
        used_roles.add(role)
        rule = _RULES[role]

        file_path, line_no = _split_exec_site(d["exec_site"])
        uri = _relative_uri(file_path, root)
        severity = d.get("severity", "medium")

        props = {
            "security-severity": _SEVERITY_TO_SCORE.get(severity, "5.5"),
            "severity": severity,
            "confidence": d.get("confidence", "medium"),
            "effect": d.get("effect", ""),
            "binary": d.get("binary", ""),
            "subcommand": d.get("subcommand"),
            "tool": d.get("tool", ""),
            "param": d.get("param"),
            "dangerous_options": d.get("dangerous_options", []),
            "tool_reachable": d.get("tool_reachable", False),
            "is_mcp_tool": d.get("is_mcp_tool", False),
            "reach_chain": d.get("reach_chain", []),
            "review_bucket": d.get("review_bucket", "finding"),
            "suggested_fix": d.get("suggested_fix", ""),
            "cwe": d.get("cwe", "CWE-88"),
            "scope": d.get("scope", "server"),
        }
        if d.get("dynamic") is not None:
            props["dynamic"] = d["dynamic"]

        sarif_res: dict = {
            "ruleId": rule["id"],
            "level": _SEVERITY_TO_LEVEL.get(severity, "warning"),
            "message": {"text": _format_message(d)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line_no},
                },
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(uri, d),
            },
            "properties": props,
        }
        fix_obj = fix_suggest.generate_fix_for_dict(d)
        if fix_obj is not None and fix_obj.edits:
            sarif_res["fixes"] = [fix_suggest.to_sarif_fix(fix_obj, uri)]
        results.append(sarif_res)

    # Always include all canonical rules so Code Scanning sees a stable taxonomy
    # even on clean scans with 0 findings.
    rules = list_rules()

    invocation: dict = {
        "executionSuccessful": failed == 0,
    }
    if failed > 0:
        invocation["toolExecutionNotifications"] = [{
            "level": "warning",
            "message": {
                "text": (
                    f"argv-guard could not fully analyze {failed}/{analyzed} "
                    f"file(s); results may be incomplete."
                ),
            },
        }]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "argv-guard",
                    "version": __version__,
                    "informationUri": INFO_URI,
                    "rules": rules,
                },
            },
            "results": results,
            "invocations": [invocation],
        }],
    }


def build_sarif(candidates: list[Candidate], analyzed: int, failed: int,
                root: Optional[str] = None,
                reachable_only: bool = False,
                cwes: Optional[set[str]] = None,
                dynamic_map: Optional[dict[tuple, dict]] = None,
                suppressions=None) -> dict:
    """Build a SARIF 2.1.0 log dict from scan candidates."""
    report = json_report.build_report(
        candidates, analyzed, failed, root=root,
        reachable_only=reachable_only, cwes=cwes,
        dynamic_map=dynamic_map,
        suppressions=suppressions,
    )
    return build_sarif_from_report(report, root=root)


def render(candidates: list[Candidate], analyzed: int, failed: int,
           root: Optional[str] = None, indent: Optional[int] = 2,
           reachable_only: bool = False,
           cwes: Optional[set[str]] = None,
           dynamic_map: Optional[dict[tuple, dict]] = None,
           suppressions=None) -> str:
    return json.dumps(
        build_sarif(
            candidates, analyzed, failed, root=root,
            reachable_only=reachable_only, cwes=cwes,
            dynamic_map=dynamic_map,
            suppressions=suppressions,
        ),
        indent=indent,
    )
