"""Core data model shared across the argv-guard pipeline.

A single Finding type flows through: the static analyzer creates it, the (future)
dynamic harness enriches evidence.dynamic, the reporter serializes it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Effect(str, Enum):
    CODE_EXEC = "code_exec"
    FILE_WRITE = "file_write"
    FILE_READ = "file_read"
    SSRF = "ssrf"
    AUTH_BYPASS = "auth_bypass"
    DATA_TAMPER = "data_tamper"
    PROMPT_INJECTION = "prompt_injection"
    INFO_LEAK = "info_leak"
    CONFIG_OVERRIDE = "config_override"


# Ordering for picking the worst reachable effect / severity.
EFFECT_RANK = {
    Effect.CODE_EXEC: 5,
    Effect.FILE_WRITE: 4,
    Effect.AUTH_BYPASS: 4,
    Effect.DATA_TAMPER: 4,
    Effect.PROMPT_INJECTION: 4,
    Effect.SSRF: 3,
    Effect.FILE_READ: 2,
    Effect.INFO_LEAK: 2,
    Effect.CONFIG_OVERRIDE: 1,
}


class Role(str, Enum):
    POSITIONAL = "positional"          # bare token; a leading '-' is read as an option
    OPTION_VALUE = "option_value"      # value right after an explicit literal flag
    OPTION_FORM = "option_form"        # tainted value spliced into an option (f"--x={v}")
    SHELL_CMD = "shell_cmd"            # CWE-78: tainted shell command string
    PATH_ARG = "path_arg"              # CWE-22: tainted filesystem path
    URL_ARG = "url_arg"                # CWE-918: tainted outbound URL / host
    SECRET_LEAK = "secret_leak"        # CWE-200: sensitive env/secret returned to caller
    ERROR_LEAK = "error_leak"          # CWE-209: raw traceback/stack returned to caller
    TRANSPORT_BIND = "transport_bind"  # CWE-306: unauthenticated 0.0.0.0 bind / weak Bearer check
    ORIGIN_POLICY = "origin_policy"    # CWE-346: missing Origin/Host validation (DNS rebinding)
    CORS_POLICY = "cors_policy"        # CWE-942: overly permissive CORS (* with credentials / MCP)
    SQL_QUERY = "sql_query"            # CWE-89: SQL injection / weak read_only guard
    NOSQL_QUERY = "nosql_query"        # CWE-943: NoSQL / Cypher query injection
    PROMPT_POISON = "prompt_poison"    # CWE-74: MCP tool poisoning / description injection
    RESOURCE_URI = "resource_uri"      # CWE-22/918/200: MCP resources/read & URI template sink
    PROMPT_TEMPLATE = "prompt_template"  # CWE-74: MCP prompts/get injection / system prompt leak
    SAMPLING_ABUSE = "sampling_abuse"  # CWE-74: MCP sampling/createMessage or elicitation untrusted forwarding
    OAUTH_TOKEN_PASSTHROUGH = "oauth_token_passthrough"  # CWE-863: MCP OAuth 2.1 token passthrough
    OAUTH_MISSING_AUDIENCE = "oauth_missing_audience"    # CWE-287: MCP OAuth 2.1 missing aud/resource indicator check
    OAUTH_WEAK_PKCE = "oauth_weak_pkce"                  # CWE-287: MCP OAuth 2.1 weak/disabled PKCE
    OAUTH_MISSING_WWW_AUTH = "oauth_missing_www_auth"    # CWE-306: MCP OAuth 2.1 missing WWW-Authenticate / metadata
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class ArgvElem:
    """One element of the argv list passed to an exec site."""
    index: int
    is_literal: bool
    literal_value: Optional[str] = None
    tainted: bool = False
    source_param: Optional[str] = None
    role: Role = Role.UNKNOWN
    src: str = ""          # short source snippet for the report


@dataclass
class ExecSite:
    kind: str              # subprocess.run | subprocess.Popen | os.execv | ...
    binary: Optional[str]  # resolved literal, or None if dynamic
    binary_dynamic: bool
    argv: list[ArgvElem]
    file: str
    line: int


@dataclass
class Tool:
    """A candidate MCP tool handler (or any function reaching an exec site)."""
    name: str
    params: list[str]
    is_mcp_tool: bool      # the function is ITSELF a tool entry point (decorator/registration)
    file: str
    line: int
    # Cross-function reachability: True when this function is transitively called
    # from a tool entry point (so its exec site is reachable from an MCP tool call,
    # even though the function is not itself the handler). is_mcp_tool implies this.
    tool_reachable: bool = False
    # "resolved" (every edge resolved by same-file def or import binding, each
    # passing a non-literal arg) | "ambiguous" (a name-only edge, or a literal-only
    # edge) | "call_only" (Python call chain without argument-flow analysis) |
    # "" (not reachable). Only a resolved chain may raise confidence.
    reach_grade: str = ""
    # the call chain from a tool entry point to this function, for the report.
    reach_chain: list[str] = field(default_factory=list)


@dataclass
class Mitigation:
    kind: str                       # end_of_options | dash_check | allowlist | schema_enum
    detail: str = ""
    param: Optional[str] = None     # the source param this guard actually protects
    line: Optional[int] = None      # source line of the guard (for sink-ordering)


@dataclass
class WrapperPolicy:
    """What a project-local exec wrapper does to the argv before running it.

    A wrapper is a user-defined function that forwards (binary, argv) to a real
    sink (execFileSync / spawn / subprocess.run). Its argv guard applies to the
    *whole* argv, not to one source param, so it is modeled here rather than as a
    per-param Mitigation. detect.py diffs this policy against the KB to decide
    whether the wrapper actually neutralizes the binary's dangerous options.

    kind:
      deny_dash  -> rejects any argv token beginning with '-' (covers every flag)
      denylist   -> rejects tokens whose flag name is in `flags` / short alias in `short`
      allowlist  -> rejects tokens whose flag name is NOT in `flags`
      unknown    -> a guard is present but argv-guard could not read its policy
                    (never treated as safe: detect.py keeps the finding, lowered
                    confidence, marked 'wrapper policy not proven')
    """
    name: str                              # wrapper function name, for the report
    kind: str                              # deny_dash | denylist | allowlist | unknown
    flags: set[str] = field(default_factory=set)   # normalized long flag names it denies/allows
    short: set[str] = field(default_factory=set)    # single-letter short flags it denies/allows
    detail: str = ""


@dataclass
class Evidence:
    taint_path: list[str] = field(default_factory=list)
    dynamic: Optional[dict] = None


@dataclass
class Finding:
    tool_name: str
    source_param: Optional[str]
    exec_site: str                 # file:line
    binary: str
    subcommand: Optional[str]
    dangerous_options: list[str]   # matching flags from KB
    effect: Effect
    role: Role
    mitigations_seen: list[Mitigation]
    confidence: Confidence
    evidence: Evidence
    suggested_fix: str
    cwe: str = "CWE-88"
    scope: str = "server"          # "server" | "sdk_library"

    @property
    def severity(self) -> str:
        if self.scope == "sdk_library":
            return "low"
        # base severity by worst-case effect; a leading-dash positional gives the
        # attacker the full option surface, so these map high.
        base = {
            Effect.CODE_EXEC: "critical",
            Effect.FILE_WRITE: "high",
            Effect.AUTH_BYPASS: "high",
            Effect.DATA_TAMPER: "high",
            Effect.PROMPT_INJECTION: "high",
            Effect.SSRF: "high",
            Effect.FILE_READ: "medium",
            Effect.INFO_LEAK: "medium",
            Effect.CONFIG_OVERRIDE: "medium",
        }[self.effect]
        if self.confidence == Confidence.LOW:
            order = ["low", "medium", "high", "critical"]
            return order[max(0, order.index(base) - 1)]
        return base

    def ident(self) -> str:
        return f"{self.exec_site}:{self.binary}:{self.source_param}"
