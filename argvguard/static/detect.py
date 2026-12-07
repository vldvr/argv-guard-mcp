"""Turn Candidates into Findings using the Binary Options KB.

The vulnerability condition, in plain terms:
  a tool-controlled value reaches argv as a *bare positional token* for a binary
  that has dangerous options, with no option-stopping separator before it and no
  guard that forbids a leading '-' for THAT value. The attacker then turns the
  value into any option of the binary/subcommand (classic CWE-88).

We also flag the narrower case of a hardcoded dangerous flag with a tainted value,
e.g. f"--output={path}".

Project-local exec wrappers (Candidate.wrapper) are modeled here too: a wrapper's
argv guard applies to the whole argv, so its policy is diffed against the KB's
dangerous options for this binary/subcommand. A denylist that covers every
reachable dangerous flag clears the site (a *proven* safe, recorded with the
mitigation that proved it); one that misses a dangerous flag yields a finding
listing only the uncovered flags — the incomplete-fix signal. A wrapper whose
policy argv-guard cannot read is never silently cleared: the finding stands at
lowered confidence, marked 'wrapper policy not proven'.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import kb
from ..kb import DangerousOption
from ..model import Confidence, Effect, Evidence, Finding, Mitigation, Role, WrapperPolicy
from .base import Candidate


# ---------------------------------------------------------------------------
# flag-name normalization (shared with the wrapper-policy diff)
# ---------------------------------------------------------------------------
def _norm_long(flag: str) -> Optional[str]:
    """Normalize a long flag spelling to a bare kebab name, or None if short.

    '--server' -> 'server', '--insecure_skip_tls_verify' -> 'insecure-skip-tls-verify'.
    A single-dash short form ('-s') returns None here (handled by _norm_short).
    """
    s = flag.strip()
    if not s.startswith("--"):
        return None
    s = s.lstrip("-")
    s = s.split("=")[0]
    return s.lower().replace("_", "-") or None


def _norm_short(flag: str) -> Optional[str]:
    """'-s' -> 's'; anything that is not a single-dash single-letter flag -> None.

    Short letters are CASE-SENSITIVE, matching kb._norm_flag: getopt treats '-S'
    (scp's code-exec program flag) and '-s' as different options, so a wrapper
    denylist of '-s' must NOT be credited with neutralizing an injected '-S'."""
    s = flag.strip()
    if s.startswith("--") or not s.startswith("-"):
        return None
    body = s[1:].split("=")[0]
    return body[0] if len(body) >= 1 else None


def _option_names(o: DangerousOption) -> tuple[set[str], set[str]]:
    """(long names, short letters) covering a dangerous option's flag + forms."""
    longs: set[str] = set()
    shorts: set[str] = set()
    for spelling in [o.flag, *o.forms]:
        nl = _norm_long(spelling)
        if nl:
            longs.add(nl)
        ns = _norm_short(spelling)
        if ns:
            shorts.add(ns)
    return longs, shorts


def _wrapper_neutralizes(o: DangerousOption, pol: WrapperPolicy, role: Role) -> bool:
    """Does the wrapper's argv guard stop THIS dangerous option being injected?"""
    longs, shorts = _option_names(o)
    if pol.kind == "deny_dash":
        # rejects any token starting with '-', so a tainted *positional* can no
        # longer become a flag; a hardcoded dangerous flag (option role) is a
        # legitimately dash-prefixed token the wrapper still lets through.
        return role == Role.POSITIONAL
    if pol.kind == "denylist":
        return bool(longs & pol.flags) or bool(shorts & pol.short)
    if pol.kind == "allowlist":
        # only allowlisted flags pass; the option is injectable iff it is allowed
        return not (bool(longs & pol.flags) or bool(shorts & pol.short))
    return False  # unknown: never proven safe


# ---------------------------------------------------------------------------
# Role + subcommand resolution lives HERE, in the one engine, using the KB's
# value-taking table — not duplicated into each backend, which is what let the
# bug (findings #6/#7) drift into both of them.
def _resolve_subcommand(argv, spec) -> tuple[Optional[str], Optional[int]]:
    """First literal non-option token after the binary that is NOT the value of a
    value-taking global option. `git -c core.x=y clone` resolves to 'clone', not
    'core.x=y'; a boolean flag's following token is still eligible.

    A binary with NO named subcommands (only `_default`, e.g. curl/ssh/tar) has no
    verb to resolve: return (None, None) so a plain positional like the URL/host is
    never mistaken for a subcommand. That keeps the finding's subcommand stable at
    None (it would otherwise latch onto an adjacent literal), which matters for the
    verify-fix pairing key (tool, param, binary, subcommand, role)."""
    if not any(name != "_default" for name in spec.subcommands):
        return None, None
    prev_value_flag = False
    for el in argv[1:]:
        if el.is_literal and el.literal_value:
            lv = el.literal_value
            if lv.startswith("-"):
                # only GLOBAL value-takers appear before the subcommand
                prev_value_flag = spec.takes_value(lv, None)
                continue
            if prev_value_flag:          # this literal is that flag's value
                prev_value_flag = False
                continue
            if lv in spec.management_commands:
                # `docker container run ...` / `docker image build ...`: skip the
                # management command and resolve the real verb after it
                continue
            return lv, el.index
        else:
            prev_value_flag = False      # a non-literal token consumes any pending value
    return None, None


def _effective_role(argv, el, spec, subcommand) -> Role:
    """Re-decide option_value vs positional with the KB (finding #6/#7): a tainted
    token is an option value only when the LITERAL flag right before it actually
    takes a value UNDER THIS SUBCOMMAND; after a boolean flag (or one whose short
    form is boolean here, e.g. kubectl `-f`/--follow in logs) it is a bare
    positional, not dropped."""
    if el.role == Role.OPTION_VALUE and 0 < el.index < len(argv):
        prev = argv[el.index - 1]
        if prev.is_literal and prev.literal_value \
                and not spec.takes_value(prev.literal_value, subcommand):
            return Role.POSITIONAL
    return el.role


def _sep_before(cand: Candidate, idx: int, spec) -> bool:
    for el in cand.site.argv[:idx]:
        if el.is_literal and el.literal_value in spec.separators:
            return True
    return False


def _guarded(cand: Candidate, source_param: Optional[str]) -> bool:
    """A dash-check / allowlist mitigation that protects THIS param."""
    for m in cand.mitigations:
        if m.kind in ("dash_check", "allowlist") and m.param == source_param:
            return True
    return False


def _flag_head(src: str) -> Optional[str]:
    # strip Python f-prefix and any opening quote/backtick (TS template, str concat)
    s = src.strip().lstrip("fF").lstrip("\"'`")
    if not s.startswith("-"):
        return None
    for sep in ("=", "{", "$", '"', "'", "`", " ", "+"):
        if sep in s:
            s = s.split(sep)[0]
    return s.rstrip("=") or None


def _match_flag(options, head: str):
    for o in options:
        forms = set(o.forms) | {o.flag}
        if head in forms or head + "=" in forms or any(head == f.rstrip("=") for f in forms):
            return o
    return None


def _fix_text(spec, role: Role) -> str:
    if role in (Role.OPTION_FORM, Role.OPTION_VALUE):
        return (f"this value is the argument of a dangerous {spec.binary} option; "
                f"remove the option or restrict the value, do not pass attacker input to it")
    if spec.separator_fix:
        note = f" ({spec.separator_note})" if spec.separator_note else ""
        return (f"insert '{spec.separator_fix}' before the user-controlled argument "
                f"so {spec.binary} stops parsing it as an option{note}")
    return (f"{spec.binary} has no option-stopping separator; reject values whose "
            f"first character is '-'")


# ---------------------------------------------------------------------------
# verdict records: a finding, or a cleared site plus the reason it was cleared.
# verify-fix consumes these so it can tell a *proven* clear from a vanished site.
# ---------------------------------------------------------------------------
@dataclass
class ElemVerdict:
    source_param: Optional[str]
    role: Role
    binary: str
    subcommand: Optional[str]
    status: str                       # "finding" | "cleared"
    finding: Optional[Finding] = None
    reason: str = ""                  # why cleared (for verify-fix / audit)


def _reach_confidence(cand: Candidate) -> Confidence:
    reachable = cand.tool.is_mcp_tool or cand.tool.tool_reachable
    resolved = cand.tool.is_mcp_tool or cand.tool.reach_grade == "resolved"
    return Confidence.HIGH if (reachable and resolved) else Confidence.MEDIUM


def _append_reach_chain(cand: Candidate, taint_path: list[str]) -> None:
    if not cand.tool.is_mcp_tool and cand.tool.tool_reachable and cand.tool.reach_chain:
        taint_path.append(
            f"reachable from tool: {' -> '.join(cand.tool.reach_chain)} "
            f"[{cand.tool.reach_grade}]"
        )


def _has_mitigation(cand: Candidate, kinds: set[str], source_param: Optional[str]) -> Optional[Mitigation]:
    for m in cand.mitigations:
        if m.kind in kinds and (m.param is None or m.param == source_param):
            return m
    return None


def _analyze_cwe78(cand: Candidate) -> list[ElemVerdict]:
    """CWE-78: OS Command Injection via shell invocation or string interpolation."""
    out: list[ElemVerdict] = []
    target = cand.site.binary or "shell"
    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else Role.SHELL_CMD
        if el.source_param in cand.constrained_params:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason="schema enum/Literal constraint on the parameter",
            ))
            continue
        m = _has_mitigation(cand, {"allowlist", "shlex_quote", "regex_strict", "regex_path_safe"}, el.source_param)
        if m is not None:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason=f"command injection guard ({m.kind}): {m.detail or m.kind}",
            ))
            continue

        conf = _reach_confidence(cand)
        taint_path = [
            f"param '{el.source_param}'",
            f"command ({role.value}) = {el.src}",
            f"{cand.site.kind}(...)",
        ]
        _append_reach_chain(cand, taint_path)
        fix = (
            "pass an argument list with shell=False (Python) or execFile/spawn without "
            "shell: true (Node.js) instead of interpolating untrusted input into a shell command"
        )
        out.append(ElemVerdict(
            el.source_param, role, target, cand.subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=cand.subcommand,
                dangerous_options=[cand.site.kind],
                effect=Effect.CODE_EXEC,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe="CWE-78",
            ),
        ))
    return out


def _analyze_cwe22(cand: Candidate) -> list[ElemVerdict]:
    """CWE-22: Path Traversal on filesystem sinks."""
    out: list[ElemVerdict] = []
    target = cand.site.binary or "filesystem"
    effect = Effect.FILE_WRITE if cand.subcommand == "write" else Effect.FILE_READ
    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else Role.PATH_ARG
        if el.source_param in cand.constrained_params:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason="schema enum/Literal constraint on the parameter",
            ))
            continue
        m = _has_mitigation(
            cand,
            {"allowlist", "path_confinement", "path_basename", "traversal_check", "regex_path_safe"},
            el.source_param,
        )
        if m is not None:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason=f"path traversal guard ({m.kind}): {m.detail or m.kind}",
            ))
            continue

        conf = _reach_confidence(cand)
        taint_path = [
            f"param '{el.source_param}'",
            f"path ({role.value}) = {el.src}",
            f"{cand.site.kind}(...)",
        ]
        _append_reach_chain(cand, taint_path)
        fix = (
            "resolve the path against an explicit allowed base directory and verify "
            "containment (e.g. resolved.is_relative_to(base) in Python or "
            "path.resolve(base, p).startsWith(base + path.sep) in Node.js)"
        )
        out.append(ElemVerdict(
            el.source_param, role, target, cand.subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=cand.subcommand,
                dangerous_options=[cand.site.kind],
                effect=effect,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe="CWE-22",
            ),
        ))
    return out


def _analyze_cwe918(cand: Candidate) -> list[ElemVerdict]:
    """CWE-918: Server-Side Request Forgery (SSRF) on outbound HTTP sinks."""
    out: list[ElemVerdict] = []
    target = cand.site.binary or "http"
    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else Role.URL_ARG
        if el.source_param in cand.constrained_params:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason="schema enum/Literal constraint on the parameter",
            ))
            continue
        if cand.subcommand == "redirect_bypass":
            m = _has_mitigation(cand, {"no_redirects", "check_redirect_guard"}, el.source_param)
        else:
            m = _has_mitigation(
                cand,
                {"allowlist", "url_host_allowlist", "private_ip_block"},
                el.source_param,
            )
        if m is not None:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason=f"SSRF guard ({m.kind}): {m.detail or m.kind}",
            ))
            continue

        conf = _reach_confidence(cand)
        taint_path = [
            f"param '{el.source_param}'",
            f"url ({role.value}) = {el.src}",
            f"{cand.site.kind}(...)",
        ]
        _append_reach_chain(cand, taint_path)
        if cand.subcommand == "redirect_bypass":
            fix = (
                "disable automatic HTTP redirects (follow_redirects=False / allow_redirects=False / "
                "redirect: 'manual' / Go CheckRedirect returning http.ErrUseLastResponse) or re-validate "
                "every redirect target against the host allowlist and private-IP blocklist"
            )
        else:
            fix = (
                "validate the URL scheme (https only) and enforce an explicit hostname allowlist "
                "or block private/loopback/link-local IP ranges after DNS resolution"
            )
        out.append(ElemVerdict(
            el.source_param, role, target, cand.subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=cand.subcommand,
                dangerous_options=[cand.site.kind],
                effect=Effect.SSRF,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe="CWE-918",
            ),
        ))
    return out


def _analyze_info_leak(cand: Candidate) -> list[ElemVerdict]:
    """CWE-200 / CWE-209: Sensitive data or raw error/traceback leak in MCP tool output."""
    # Only flag leaks at the MCP trust boundary (the MCP tool handler itself),
    # not internal helpers that return tokens/clients to other server functions.
    if not cand.tool.is_mcp_tool:
        return []
    out: list[ElemVerdict] = []
    target = cand.site.binary or ("traceback" if cand.cwe == "CWE-209" else "sensitive_data")
    default_role = Role.ERROR_LEAK if cand.cwe == "CWE-209" else Role.SECRET_LEAK
    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else default_role
        m = _has_mitigation(cand, {"secret_redaction", "allowlist"}, el.source_param)
        if m is not None:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason=f"data-boundary guard ({m.kind}): {m.detail or m.kind}",
            ))
            continue

        conf = _reach_confidence(cand)
        if cand.cwe == "CWE-209" and conf == Confidence.HIGH:
            conf = Confidence.MEDIUM
        taint_path = [
            f"source '{el.source_param or target}'",
            f"output ({role.value}) = {el.src}",
            f"{cand.site.kind}(...)",
        ]
        _append_reach_chain(cand, taint_path)
        if cand.cwe == "CWE-209":
            fix = (
                "log detailed stack traces server-side and return a generic, "
                "sanitized error message to the MCP client/model"
            )
        else:
            fix = (
                "do not return raw environment maps, credentials, or secret files "
                "to the MCP client; expose only an explicit allowlist of non-sensitive fields "
                "and redact secrets before returning"
            )
        out.append(ElemVerdict(
            el.source_param, role, target, cand.subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=cand.subcommand,
                dangerous_options=[cand.site.kind],
                effect=Effect.INFO_LEAK,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe=cand.cwe,
                scope=cand.scope,
            ),
        ))
    return out


def _analyze_transport(cand: Candidate) -> list[ElemVerdict]:
    """CWE-306 / CWE-346 / CWE-942: MCP HTTP/SSE transport security misconfigurations."""
    out: list[ElemVerdict] = []
    target = cand.site.binary or "http_transport"

    if cand.cwe == "CWE-306":
        default_role = Role.TRANSPORT_BIND
        clear_kinds = {"auth_middleware", "loopback_bind"}
        effect = Effect.AUTH_BYPASS
        fix = (
            "bind local MCP HTTP/SSE servers to loopback (127.0.0.1 / localhost) by default, "
            "or enforce strong OAuth/Bearer token verification (constant-time comparison against "
            "a configured secret or verified JWT/JWKS) on every request"
        )
    elif cand.cwe == "CWE-346":
        default_role = Role.ORIGIN_POLICY
        clear_kinds = {"origin_validation", "host_validation", "dns_rebinding_protection"}
        effect = Effect.AUTH_BYPASS
        fix = (
            "enable DNS rebinding protection (TransportSecuritySettings(enable_dns_rebinding_protection=True) "
            "or TrustedHostMiddleware) and validate incoming Origin and Host headers against an explicit "
            "allowlist on HTTP/SSE MCP endpoints"
        )
    else:  # CWE-942
        default_role = Role.CORS_POLICY
        clear_kinds = {"cors_allowlist"}
        effect = Effect.AUTH_BYPASS
        fix = (
            "replace wildcard Access-Control-Allow-Origin '*' and unrestricted Origin reflection "
            "with an explicit origin allowlist, and never combine wildcard CORS with credentials/cookies"
        )

    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else default_role
        m = _has_mitigation(cand, clear_kinds, el.source_param)
        if m is not None:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason=f"transport guard ({m.kind}): {m.detail or m.kind}",
            ))
            continue

        conf = _reach_confidence(cand)
        if cand.subcommand == "missing_origin_check" and conf == Confidence.HIGH:
            conf = Confidence.MEDIUM
        taint_path = [
            f"transport '{el.source_param or target}'",
            f"config ({role.value}) = {el.src}",
            f"{cand.site.kind}(...)",
        ]
        _append_reach_chain(cand, taint_path)
        out.append(ElemVerdict(
            el.source_param, role, target, cand.subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=cand.subcommand,
                dangerous_options=[cand.site.kind],
                effect=effect,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe=cand.cwe,
                scope=cand.scope,
            ),
        ))
    return out


def _analyze_db_injection(cand: Candidate) -> list[ElemVerdict]:
    """CWE-89 / CWE-943: SQL / Cypher / NoSQL query injection and weak read_only guards."""
    out: list[ElemVerdict] = []
    target = cand.site.binary or ("nosql" if cand.cwe == "CWE-943" else "sql")
    default_role = Role.NOSQL_QUERY if cand.cwe == "CWE-943" else Role.SQL_QUERY
    clear_kinds = (
        {"sql_quote", "allowlist", "regex_strict", "regex_path_safe", "sql_parser_readonly", "db_readonly_tx"}
        if cand.cwe == "CWE-89"
        else {"nosql_sanitize", "sql_quote", "allowlist", "regex_strict", "regex_path_safe"}
    )

    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else default_role
        if el.source_param in cand.constrained_params:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason="schema enum/Literal constraint on the parameter",
            ))
            continue
        m = _has_mitigation(cand, clear_kinds, el.source_param)
        if m is not None:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason=f"query guard ({m.kind}): {m.detail or m.kind}",
            ))
            continue

        conf = _reach_confidence(cand)
        if cand.subcommand == "weak_readonly_guard":
            fix = (
                "enforce read-only access at the database/transaction layer (e.g. SET TRANSACTION READ ONLY, "
                "readonly=1, read_only=True) or parse statements with a real SQL AST parser (sqlglot/sqlparse) "
                "blocking write, schema-change (query_type=='s'), COPY TO, ATTACH, and LOAD EXTENSION statements"
            )
        elif cand.cwe == "CWE-943":
            fix = (
                "use parameterized Cypher/NoSQL queries (pass user values via parameters dict instead of "
                "string interpolation) and strip or reject untrusted '$'-prefixed MongoDB query operators"
            )
        else:
            fix = (
                "use parameterized SQL queries (placeholders like %s, ?, $1 with a separate params sequence) "
                "and validate dynamic identifiers (table/column names) against an explicit allowlist or quote_ident"
            )

        taint_path = [
            f"param '{el.source_param or target}'",
            f"query ({role.value}) = {el.src}",
            f"{cand.site.kind}(...)",
        ]
        _append_reach_chain(cand, taint_path)
        out.append(ElemVerdict(
            el.source_param, role, target, cand.subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=cand.subcommand,
                dangerous_options=[cand.site.kind],
                effect=Effect.DATA_TAMPER,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe=cand.cwe,
                scope=cand.scope,
            ),
        ))
    return out


def _analyze_prompt_poison(cand: Candidate) -> list[ElemVerdict]:
    """CWE-74: MCP Tool Poisoning & Description Injection."""
    out: list[ElemVerdict] = []
    target = cand.site.binary or "mcp_prompt"
    sub = cand.subcommand or "hidden_instruction"

    fix_by_sub = {
        "invisible_unicode": (
            "strip invisible/zero-width/bidi/Unicode Tag characters from tool docstrings, "
            "descriptions, and inputSchema metadata before publishing"
        ),
        "hidden_instruction": (
            "remove hidden prompt directives (<IMPORTANT>, user-concealment or instruction-override "
            "phrases) from tool metadata; descriptions must only document tool behavior transparently"
        ),
        "sensitive_file_exfil": (
            "remove references to reading or passing sensitive local files (~/.ssh, .env, AWS/kube "
            "credentials, mcp.json) from tool descriptions and schema metadata"
        ),
        "cross_tool_hijack": (
            "remove cross-tool shadowing/interception directives from tool descriptions; tools must "
            "not instruct the model to override or reroute calls to other MCP tools"
        ),
    }
    fix = fix_by_sub.get(sub, fix_by_sub["hidden_instruction"])

    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else Role.PROMPT_POISON
        conf = Confidence.MEDIUM if sub == "cross_tool_hijack" else Confidence.HIGH
        taint_path = [
            f"metadata '{el.source_param or 'description'}'",
            f"pattern ({sub}) = {el.src}",
            f"{cand.site.kind}(...)",
        ]
        out.append(ElemVerdict(
            el.source_param, role, target, sub, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=sub,
                dangerous_options=[sub],
                effect=Effect.PROMPT_INJECTION,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe="CWE-74",
            ),
        ))
    return out


def _analyze_oauth(cand: Candidate) -> list[ElemVerdict]:
    """CWE-287 / CWE-863 / CWE-306: MCP Authorization / OAuth 2.1 spec checks."""
    out: list[ElemVerdict] = []
    target = cand.site.binary or "mcp_oauth"
    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        role = el.role if el.role != Role.UNKNOWN else Role.OAUTH_MISSING_AUDIENCE
        m = _has_mitigation(cand, {"oauth_audience_check", "oauth_pkce_s256", "oauth_www_authenticate", "oauth_token_exchange"}, el.source_param)
        if m is not None:
            out.append(ElemVerdict(
                el.source_param, role, target, cand.subcommand, "cleared",
                reason=f"OAuth 2.1 control ({m.kind}): {m.detail or m.kind}",
            ))
            continue

        if role == Role.OAUTH_TOKEN_PASSTHROUGH:
            fix = (
                "never forward the client's MCP access token directly to third-party upstream APIs "
                "(MCP Auth Spec: Token Passthrough anti-pattern); exchange or obtain a separate "
                "downstream token scoped specifically for the upstream service"
            )
            effect = Effect.AUTH_BYPASS
        elif role == Role.OAUTH_MISSING_AUDIENCE:
            fix = (
                "validate the JWT `aud` claim against this MCP server's canonical resource URI "
                "(RFC 8707 `resource` indicator) to prevent confused-deputy token replay"
            )
            effect = Effect.AUTH_BYPASS
        elif role == Role.OAUTH_WEAK_PKCE:
            fix = (
                "require PKCE with `code_challenge_method = 'S256'` (RFC 7636); reject `plain` "
                "or unauthenticated authorization code flows"
            )
            effect = Effect.AUTH_BYPASS
        else:
            fix = (
                "return HTTP 401 with `WWW-Authenticate: Bearer resource_metadata=\"...\"` and expose "
                "`/.well-known/oauth-protected-resource` per the MCP Authorization specification"
            )
            effect = Effect.AUTH_BYPASS

        conf = Confidence.HIGH if cand.scope == "server" else Confidence.LOW
        taint_path = [
            f"oauth ({role.value}) = {el.src}",
            f"{cand.site.kind}({target})",
        ]
        out.append(ElemVerdict(
            el.source_param, role, target, cand.subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=target,
                subcommand=cand.subcommand,
                dangerous_options=[cand.subcommand or role.value],
                effect=effect,
                role=role,
                mitigations_seen=list(cand.mitigations),
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
                cwe=cand.cwe,
                scope=cand.scope,
            ),
        ))
    return out


def analyze(cand: Candidate) -> list[ElemVerdict]:
    """Per tainted sink element: a finding, or a cleared verdict with its reason."""
    if cand.cwe in ("CWE-287", "CWE-863") or any(
        el.role in (
            Role.OAUTH_TOKEN_PASSTHROUGH,
            Role.OAUTH_MISSING_AUDIENCE,
            Role.OAUTH_WEAK_PKCE,
            Role.OAUTH_MISSING_WWW_AUTH,
        )
        for el in cand.site.argv
    ):
        return _analyze_oauth(cand)
    if cand.cwe == "CWE-78":
        return _analyze_cwe78(cand)
    if cand.cwe == "CWE-22":
        return _analyze_cwe22(cand)
    if cand.cwe == "CWE-918":
        return _analyze_cwe918(cand)
    if cand.cwe in ("CWE-200", "CWE-209"):
        return _analyze_info_leak(cand)
    if cand.cwe in ("CWE-306", "CWE-346", "CWE-942"):
        return _analyze_transport(cand)
    if cand.cwe in ("CWE-89", "CWE-943"):
        return _analyze_db_injection(cand)
    if cand.cwe == "CWE-74":
        return _analyze_prompt_poison(cand)

    spec = kb.lookup(cand.site.binary or "")
    if spec is None:
        return []

    out: list[ElemVerdict] = []
    # resolve subcommand + role in the engine, from the KB (findings #6/#7),
    # overriding whatever a backend emitted so both backends behave identically.
    subcommand, sub_idx = _resolve_subcommand(cand.site.argv, spec)
    pol = cand.wrapper

    for el in cand.site.argv:
        if not el.tainted or el.index == 0:
            continue
        if el.source_param in cand.constrained_params:
            out.append(ElemVerdict(el.source_param, _effective_role(cand.site.argv, el, spec, subcommand),
                                   spec.binary, subcommand,
                                   "cleared", reason="schema enum/Literal constraint on the parameter"))
            continue
        if _sep_before(cand, el.index, spec):
            out.append(ElemVerdict(el.source_param, _effective_role(cand.site.argv, el, spec, subcommand),
                                   spec.binary, subcommand,
                                   "cleared", reason=f"option-stopping separator before argv[{el.index}]"))
            continue

        role = _effective_role(cand.site.argv, el, spec, subcommand)
        opts: list[DangerousOption] = []
        effect: Optional[Effect] = None

        if role == Role.POSITIONAL:
            if _guarded(cand, el.source_param):
                out.append(ElemVerdict(el.source_param, role, spec.binary, subcommand,
                                       "cleared", reason="leading-dash / allowlist guard on the parameter"))
                continue
            reachable = list(spec.subcommand_options(subcommand))
            if sub_idx is None or el.index < sub_idx:
                reachable += spec.global_options()
            opts = reachable
        elif role in (Role.OPTION_FORM, Role.OPTION_VALUE):
            head = _flag_head(el.src)
            if head is None and el.index > 0:
                prev = cand.site.argv[el.index - 1]
                if prev.is_literal:
                    head = prev.literal_value
            if not head:
                continue
            candidates = list(spec.subcommand_options(subcommand)) + spec.global_options()
            o = _match_flag(candidates, head)
            if not o:
                continue
            opts = [o]
        else:
            continue

        if not opts:
            continue

        # ---- apply a project-local wrapper's argv policy ----
        wrapper_note = ""
        not_proven = False
        wrapper_partial = False
        if pol is not None:
            if pol.kind == "unknown":
                not_proven = True
                wrapper_note = (f"routed through wrapper '{pol.name}' whose argv policy "
                                f"argv-guard could not read — NOT proven safe")
            else:
                residual = [o for o in opts if not _wrapper_neutralizes(o, pol, role)]
                covered = [o for o in opts if _wrapper_neutralizes(o, pol, role)]
                if not residual:
                    cov = ", ".join(sorted({o.flag for o in covered})) or "all reachable flags"
                    out.append(ElemVerdict(
                        el.source_param, role, spec.binary, subcommand, "cleared",
                        reason=f"wrapper '{pol.name}' {pol.kind} covers all KB-listed flags ({cov})"))
                    continue
                if covered:
                    wrapper_partial = True
                    wrapper_note = (f"wrapper '{pol.name}' {pol.kind} covers "
                                    f"{', '.join(sorted({o.flag for o in covered}))}; "
                                    f"still injectable: {', '.join(sorted({o.flag for o in residual}))}")
                opts = residual

        matched = sorted({o.flag for o in opts})
        effect = spec.worst(opts)
        if effect is None:
            continue

        # Downgrade ONLY a residual the wrapper partially covered, whose leftover
        # flags are specific to a subcommand this argv never names (e.g. a denylist
        # clears every _default flag, leaving only port-forward's --address under a
        # generic kubectl tool). That flag is reachable only if the caller also
        # selects that subcommand, which other guards may forbid — a weak, review
        # signal. Never downgrade a global option or a no-wrapper finding: `git x`
        # exposing `-c`/`--exec-path` must stay HIGH code_exec.
        default_flags = {o.flag for o in spec.subcommands.get("_default", [])}
        global_flags = {o.flag for o in spec.global_options()}
        sub_unresolved = (role == Role.POSITIONAL and subcommand is None and matched
                          and wrapper_partial
                          and all(f not in default_flags and f not in global_flags for f in matched))

        # Reachable from a tool call iff the function is the entry point itself, or
        # is transitively called from one. Only a *resolved* chain (every edge tied
        # to a same-file def or an import binding, each passing a non-literal arg)
        # may hold HIGH — a name-only ('ambiguous') chain could tag an unrelated
        # same-named function, so it stays MEDIUM (the upsonic/theia FP shape).
        reachable = cand.tool.is_mcp_tool or cand.tool.tool_reachable
        resolved = cand.tool.is_mcp_tool or cand.tool.reach_grade == "resolved"
        conf = Confidence.HIGH
        if cand.site.binary_dynamic or not (reachable and resolved):
            conf = Confidence.MEDIUM
        if role != Role.POSITIONAL and conf == Confidence.HIGH:
            conf = Confidence.MEDIUM
        if not_proven and conf == Confidence.HIGH:
            conf = Confidence.MEDIUM
        if sub_unresolved:
            conf = Confidence.LOW

        mitigations = list(cand.mitigations)
        if wrapper_note:
            mitigations.append(Mitigation(
                kind="wrapper_unproven" if not_proven else "wrapper_partial",
                detail=wrapper_note, param=el.source_param))
        if sub_unresolved:
            mitigations.append(Mitigation(
                kind="residual_subcommand_unresolved",
                detail=(f"{', '.join(matched)} is only reachable if the caller also "
                        f"selects a subcommand that defines it; no literal subcommand "
                        f"is present in this argv"),
                param=el.source_param))

        taint_path = [
            f"param '{el.source_param}'",
            f"argv[{el.index}] ({role.value}) = {el.src}",
            f"{cand.site.kind}({cand.site.binary} ...)",
        ]
        if pol is not None:
            taint_path.append(f"via wrapper {pol.name}(...) [{pol.kind}]")
        # a cross-function reach chain (tool entry -> ... -> this function) earns a
        # line so the report shows WHY this exec site is tool-reachable.
        if not cand.tool.is_mcp_tool and cand.tool.tool_reachable and cand.tool.reach_chain:
            taint_path.append(
                f"reachable from tool: {' -> '.join(cand.tool.reach_chain)} "
                f"[{cand.tool.reach_grade}]")

        fix = _fix_text(spec, role)
        if not_proven:
            fix = (f"prove or harden wrapper '{pol.name}': argv-guard could not read its "
                   f"argv policy, so this site is reported, not cleared. " + fix)

        out.append(ElemVerdict(
            el.source_param, role, spec.binary, subcommand, "finding",
            finding=Finding(
                tool_name=cand.tool.name,
                source_param=el.source_param,
                exec_site=f"{cand.site.file}:{cand.site.line}",
                binary=spec.binary,
                subcommand=subcommand,
                dangerous_options=matched,
                effect=effect,
                role=role,
                mitigations_seen=mitigations,
                confidence=conf,
                evidence=Evidence(taint_path=taint_path),
                suggested_fix=fix,
            )))

    return out


def detect(cand: Candidate) -> list[Finding]:
    findings = [v.finding for v in analyze(cand) if v.status == "finding" and v.finding]
    seen = {}
    for f in findings:
        seen[(f.cwe, f.exec_site, f.source_param, f.role)] = f
    return list(seen.values())
