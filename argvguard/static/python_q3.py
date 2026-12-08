"""Q3 static extractors for Python MCP servers: CWE-78, CWE-22, CWE-918, CWE-200/209.

Reuses the shared Candidate / ExecSite / Tool / Mitigation pipeline and cross-file
tool reachability from python_backend.py / python_reach.py.
Standard library only.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate, fast_source_segment
from .python_reach import FUNCTIONS, resolve_module_symbols, scope_nodes

_SKIP_PARAMS = {"self", "cls", "ctx", "context"}
_SUBPROCESS_CALLS = {"run", "call", "check_call", "check_output", "Popen"}
_SHELL_BINARIES = {"sh", "bash", "zsh", "dash", "ksh", "csh", "cmd", "cmd.exe", "powershell", "pwsh"}
_SHELL_C_FLAGS = {"-c", "/c", "/C", "-Command", "-command"}

_PY_FS_READ_CALLS = {"os.listdir", "os.scandir", "os.walk"}
_PY_FS_WRITE_CALLS = {
    "os.remove", "os.unlink", "os.rmdir", "os.makedirs", "os.mkdir",
    "os.rename", "os.replace",
    "shutil.rmtree", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move",
}
_PY_PATH_READ_METHODS = {"read_text", "read_bytes", "iterdir", "glob", "rglob"}
_PY_PATH_WRITE_METHODS = {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "rename", "replace"}

_PY_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}
_PY_HTTP_MODULES = {"requests", "httpx", "aiohttp"}
_PY_HTTP_CLIENT_EXACT = {"http", "http_client", "httpclient", "httpx_client", "session", "http_session", "client", "async_client"}
_PY_URL_HINT_RE = re.compile(r"(url|uri|endpoint|href|link|webhook|target|host|addr)", re.IGNORECASE)
_PY_URLLIB_SINKS = {"urllib.request.urlopen", "urlopen"}
_HARDCODED_HOST_RE = re.compile(r"^https?://[^/\s{}$]+/", re.IGNORECASE)
_HARDCODED_BASE_URL_RE = re.compile(r"^https?://[^/\s{}$]+", re.IGNORECASE)
_NON_PATH_TYPE_NAMES = {"int", "float", "bool", "Repo", "git.Repo"}
_PROCESS_CALL_NAMES = {"run", "call", "check_call", "check_output", "Popen", "create_subprocess_exec", "create_subprocess_shell"}

_SECRET_ENV_KEY_RE = re.compile(
    r"(SECRET|TOKEN|API_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY|ACCESS_?KEY|DATABASE_?URL)",
    re.IGNORECASE,
)
_SENSITIVE_FILE_RE = re.compile(
    r"(^|/)(\.env(\.[a-z0-9_-]+)?|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow|\.npmrc|\.netrc)$",
    re.IGNORECASE,
)
_REDACT_FN_RE = re.compile(r"(redact|mask|sanitize|scrub|filter_env|safe_env)", re.IGNORECASE)

# Regex that admits only safe identifier/hostname/filename characters (no shell metachars or spaces)
_STRICT_SAFE_REGEX_RE = re.compile(
    r"^(?:\^|\\A)?(?:(?:\[[a-zA-Z0-9_.\-]+\]|\\w|\\d|[a-zA-Z0-9_\-])(?:[*+?]?|\{[0-9,]+\}))+(?:\$|\\Z)?$"
)


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _const_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node: ast.AST) -> Optional[bool]:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _snippet(source: str, node: ast.AST, max_len: int = 80) -> str:
    seg = fast_source_segment(source, node)
    if not seg:
        return ""
    s = " ".join(seg.split())
    return s if len(s) <= max_len else s[: max_len - 3] + "..."


def _is_shlex_quote(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    chain = _attr_chain(node.func)
    return chain in ("shlex.quote", "pipes.quote", "quote")


def _is_hash_digest(node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr == "hexdigest"
    return False


def _is_path_basename(node: ast.AST, path_obj_vars: Optional[set[str]] = None) -> bool:
    if isinstance(node, ast.Call):
        chain = _attr_chain(node.func)
        if chain in ("os.path.basename", "posixpath.basename", "ntpath.basename", "basename"):
            return True
    if isinstance(node, ast.Attribute) and node.attr in ("name", "stem"):
        if isinstance(node.value, ast.Call) and _attr_chain(node.value.func) in ("Path", "pathlib.Path", "PurePath"):
            return True
        if path_obj_vars and isinstance(node.value, ast.Name) and node.value.id in path_obj_vars:
            return True
    return False


def _is_path_resolve_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    chain = _attr_chain(node.func)
    if chain in ("os.path.realpath", "os.path.abspath", "os.path.normpath", "realpath", "abspath"):
        return True
    if isinstance(node.func, ast.Attribute) and node.func.attr == "resolve":
        return True
    return False


def _is_write_mode(mode: Optional[str]) -> bool:
    if not mode:
        return False
    return any(ch in mode for ch in ("w", "a", "x", "+"))


def _strict_regex_kind(pat: str, *, fullmatch: bool = False) -> Optional[str]:
    """Return 'regex_path_safe' (no dots/slashes), 'regex_strict' (shell-safe), or None."""
    if not pat:
        return None
    if not fullmatch:
        if not (pat.startswith("^") or pat.startswith(r"\A")):
            return None
        if not (pat.endswith("$") or pat.endswith(r"\Z")):
            return None
    body = pat[2:] if pat.startswith(r"\A") else (pat[1:] if pat.startswith("^") else pat)
    body = body[:-2] if body.endswith(r"\Z") else (body[:-1] if body.endswith("$") else body)
    # Reject wildcards, slashes, spaces, and shell metacharacters
    for bad in (".*", ".+", "/", ";", "|", "&", "`", "$", "(", ")", "<", ">", " ", r"\s"):
        if bad in body:
            return None
    if not _STRICT_SAFE_REGEX_RE.match(pat):
        return None
    # Patterns that forbid '.' altogether cannot match '..' and are also safe for CWE-22
    if "." not in body:
        return "regex_path_safe"
    return "regex_strict"


def _is_non_path_annotation(ann: Optional[ast.AST]) -> bool:
    if ann is None:
        return False
    if isinstance(ann, ast.Name):
        return ann.id in _NON_PATH_TYPE_NAMES
    if isinstance(ann, ast.Attribute):
        ch = _attr_chain(ann)
        return ch in _NON_PATH_TYPE_NAMES or ann.attr in _NON_PATH_TYPE_NAMES
    # Python 3.10+ union: `int | None`
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        sides = [ann.left, ann.right]
        non_none = [s for s in sides if not (isinstance(s, ast.Constant) and s.value is None)]
        return bool(non_none) and all(_is_non_path_annotation(s) for s in non_none)
    # typing.Optional[int]
    if isinstance(ann, ast.Subscript) and _attr_chain(ann.value) in ("Optional", "typing.Optional"):
        return _is_non_path_annotation(ann.slice)
    return False


def _extract_non_path_params(fn: ast.AST) -> set[str]:
    args = fn.args  # type: ignore[attr-defined]
    all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
    return {a.arg for a in all_args if a.arg not in _SKIP_PARAMS and _is_non_path_annotation(a.annotation)}


def collect_module_url_consts(tree: ast.AST) -> set[str]:
    """Collect module-level string constants that define an http(s):// base URL."""
    consts: set[str] = set()
    body = getattr(tree, "body", [])
    for stmt in body:
        if isinstance(stmt, ast.Assign):
            val = _const_str(stmt.value)
            if val and _HARDCODED_BASE_URL_RE.match(val):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        consts.add(tgt.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            val = _const_str(stmt.value)
            if val and _HARDCODED_BASE_URL_RE.match(val):
                consts.add(stmt.target.id)
    return consts


def collect_module_regex_consts(tree: ast.AST) -> dict[str, str]:
    """Collect module-level `PAT = re.compile(r'...')` constants."""
    out: dict[str, str] = {}
    body = getattr(tree, "body", [])
    for stmt in body:
        targets: list[ast.AST] = []
        val = None
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
            val = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            targets = [stmt.target]
            val = stmt.value
        if isinstance(val, ast.Call) and _attr_chain(val.func) in ("re.compile", "compile") and val.args:
            pat = _const_str(val.args[0])
            if pat:
                for tgt in targets:
                    if isinstance(tgt, ast.Name):
                        out[tgt.id] = pat
    return out


_REDACT_VALUE_TOKENS = ("redacted", "***", "[masked]", "<redacted>", "****")


@dataclass
class Q3FuncSummary:
    """Interprocedural Q3 summary for a single Python function."""
    params: list[str] = field(default_factory=list)
    # param_index -> mitigation kinds enforced when function returns normally
    guarded_params: dict[int, set[str]] = field(default_factory=dict)
    # param_index -> mitigation kinds guaranteed when boolean predicate returns True
    predicate_params: dict[int, set[str]] = field(default_factory=dict)
    # True if function scrubs/redacts sensitive data
    is_redactor: bool = False


@dataclass
class Q3ProjectContext:
    """Cross-file Q3 summaries, constants, and caller-argument guarantees."""
    exports: dict[Path, dict[str, tuple[Path, ast.AST]]] = field(default_factory=dict)
    mod_imports: dict[Path, dict[str, Path]] = field(default_factory=dict)
    module_url_consts: dict[Path, set[str]] = field(default_factory=dict)
    module_regex_consts: dict[Path, dict[str, str]] = field(default_factory=dict)
    summaries: dict[tuple[Path, ast.AST], Q3FuncSummary] = field(default_factory=dict)
    # (path, class_name, method_name) -> (path, method_fn_node) for local static/class validators
    class_methods: dict[tuple[Path, str, str], tuple[Path, ast.AST]] = field(default_factory=dict)
    # (callee_path, callee_fn) -> param_index -> set of safe tags guaranteed by ALL resolved callers
    caller_safe_params: dict[tuple[Path, ast.AST], dict[int, set[str]]] = field(default_factory=dict)


def _resolve_py_callee(
    func_node: ast.AST,
    cur_path: Path,
    exports: dict[Path, dict[str, tuple[Path, ast.AST]]],
    mod_imports: dict[Path, dict[str, Path]],
    class_methods: Optional[dict[tuple[Path, str, str], tuple[Path, ast.AST]]] = None,
) -> Optional[tuple[Path, ast.AST]]:
    if isinstance(func_node, ast.Name):
        return exports.get(cur_path, {}).get(func_node.id)
    if isinstance(func_node, ast.Attribute) and isinstance(func_node.value, ast.Name):
        target_mod = mod_imports.get(cur_path, {}).get(func_node.value.id)
        if target_mod is not None:
            return exports.get(target_mod, {}).get(func_node.attr)
        if class_methods is not None:
            cm = class_methods.get((cur_path, func_node.value.id, func_node.attr))
            if cm is not None:
                return cm
    return None


def _call_arg_for_param(call: ast.Call, param_idx: int, param_names: list[str]) -> Optional[ast.AST]:
    if param_idx < len(call.args):
        return call.args[param_idx]
    if 0 <= param_idx < len(param_names):
        pname = param_names[param_idx]
        for kw in call.keywords:
            if kw.arg == pname:
                return kw.value
    return None


def _if_body_rejects(body: list[ast.stmt]) -> bool:
    """True if an `if` branch immediately raises or early-returns (reject guard)."""
    for stmt in body:
        if isinstance(stmt, ast.Raise):
            return True
        if isinstance(stmt, ast.Return):
            if stmt.value is None:
                return True
            if isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                return False
            if isinstance(stmt.value, ast.Tuple) and stmt.value.elts:
                first = stmt.value.elts[0]
                if isinstance(first, ast.Constant) and first.value is True:
                    return False
            return True
    return False


def _fn_is_redactor(fn: ast.AST) -> bool:
    """True if function body redacts/filters secret keys or masks values."""
    name = getattr(fn, "name", "")
    if _REDACT_FN_RE.search(name):
        return True
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            ch = _attr_chain(node.func)
            last = ch.split(".")[-1] if ch else ""
            if _REDACT_FN_RE.search(last):
                return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            low = node.value.strip().lower()
            if any(tok in low for tok in _REDACT_VALUE_TOKENS):
                return True
        if isinstance(node, ast.DictComp):
            for gen in node.generators:
                for cond in gen.ifs:
                    src = ast.dump(cond)
                    if "SECRET" in src or "TOKEN" in src or "PASSWORD" in src or "KEY" in src:
                        return True
    return False


def _extract_predicate_guards(
    fn: ast.AST,
    analyzer: "_Q3FuncAnalyzer",
) -> dict[int, set[str]]:
    """Detect boolean predicate helpers like `def is_valid_id(x): return bool(ID_RE.fullmatch(x))`."""
    preds: dict[int, set[str]] = {}
    p_index = {p: i for i, p in enumerate(analyzer.params)}
    for node in scope_nodes(fn.body):
        if not isinstance(node, ast.Return) or node.value is None:
            continue
        expr = node.value
        # Unwrap bool(...)
        if isinstance(expr, ast.Call) and _attr_chain(expr.func) == "bool" and expr.args:
            expr = expr.args[0]
        # 1. return re.fullmatch(pat, x) / PAT.fullmatch(x)
        if isinstance(expr, ast.Call):
            chain = _attr_chain(expr.func)
            if chain in ("re.fullmatch", "re.match") and len(expr.args) >= 2:
                pat = _const_str(expr.args[0])
                t = analyzer._expr_taint(expr.args[1])
                rkind = _strict_regex_kind(pat, fullmatch=(chain == "re.fullmatch")) if pat else None
                if rkind and t in p_index:
                    preds.setdefault(p_index[t], set()).add(rkind)
            elif isinstance(expr.func, ast.Attribute) and expr.func.attr in ("fullmatch", "match") and expr.args:
                if isinstance(expr.func.value, ast.Name) and expr.func.value.id in analyzer.module_regex_consts:
                    pat = analyzer.module_regex_consts[expr.func.value.id]
                    t = analyzer._expr_taint(expr.args[0])
                    rkind = _strict_regex_kind(pat, fullmatch=(expr.func.attr == "fullmatch"))
                    if rkind and t in p_index:
                        preds.setdefault(p_index[t], set()).add(rkind)
            elif isinstance(expr.func, ast.Attribute) and expr.func.attr == "is_relative_to":
                t = analyzer._expr_taint(expr.func.value)
                if t in p_index:
                    preds.setdefault(p_index[t], set()).add("path_confinement")
            elif isinstance(expr.func, ast.Attribute) and expr.func.attr == "startswith" and expr.args:
                recv = expr.func.value
                if isinstance(recv, ast.Call) and _attr_chain(recv.func) == "str" and recv.args:
                    recv = recv.args[0]
                is_res = (isinstance(recv, ast.Name) and recv.id in analyzer.resolved_path_vars) or _is_path_resolve_call(recv)
                t = analyzer._expr_taint(recv)
                if is_res and t in p_index:
                    preds.setdefault(p_index[t], set()).add("path_confinement")
        # 2. return parsed.hostname in ALLOWED / x in ALLOWED
        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and isinstance(expr.ops[0], ast.In):
            left = expr.left
            if isinstance(left, ast.Attribute) and left.attr in ("hostname", "netloc", "host"):
                t = analyzer.parsed_url_vars.get(left.value.id) if isinstance(left.value, ast.Name) else analyzer._expr_taint(left.value)
                if t in p_index:
                    preds.setdefault(p_index[t], set()).add("url_host_allowlist")
            else:
                t = analyzer._expr_taint(left)
                comp = expr.comparators[0]
                if t in p_index and (
                    isinstance(comp, (ast.Set, ast.List, ast.Tuple))
                    or (isinstance(comp, ast.Name) and (comp.id.isupper() or any(w in comp.id.lower() for w in ("allow", "valid", "safe", "whitelist"))))
                ):
                    preds.setdefault(p_index[t], set()).add("allowlist")
        # 3. return os.path.commonpath([base, resolved]) == base
        if isinstance(expr, ast.Compare) and isinstance(expr.left, ast.Call):
            if _attr_chain(expr.left.func) in ("os.path.commonpath", "commonpath"):
                t = analyzer._expr_taint(expr.left)
                if t in p_index:
                    preds.setdefault(p_index[t], set()).add("path_confinement")
        # 4. return not ip_address(...).is_private
        src_ret = _snippet(analyzer.source, expr, max_len=200)
        if any(tok in src_ret for tok in (".is_private", ".is_loopback", ".is_link_local", ".is_reserved")):
            t = analyzer._expr_taint(expr)
            if t in p_index:
                preds.setdefault(p_index[t], set()).add("private_ip_block")
    return preds


def build_q3_project_context(modules: dict[Path, tuple[str, ast.AST]], root: Path) -> Q3ProjectContext:
    """Build cross-file Q3 guard/redactor summaries and caller-argument safety guarantees."""
    definitions, exports, mod_imports = resolve_module_symbols(modules, root)
    ctx = Q3ProjectContext(
        exports=exports,
        mod_imports=mod_imports,
        module_url_consts={p: collect_module_url_consts(t) for p, (_, t) in modules.items()},
        module_regex_consts={p: collect_module_regex_consts(t) for p, (_, t) in modules.items()},
    )

    all_fns: list[tuple[Path, str, ast.AST]] = []
    for path, (source, tree) in modules.items():
        for stmt in tree.body:
            if isinstance(stmt, ast.ClassDef):
                for m in stmt.body:
                    if isinstance(m, FUNCTIONS):
                        ctx.class_methods[(path, stmt.name, m.name)] = (path, m)
        for node in ast.walk(tree):
            if isinstance(node, FUNCTIONS):
                all_fns.append((path, source, node))

    analyzers: dict[tuple[Path, ast.AST], _Q3FuncAnalyzer] = {}
    calls_by_fn: dict[tuple[Path, ast.AST], list[tuple[ast.Call, tuple[Path, ast.AST]]]] = {}

    def _summarize_one(path: Path, source: str, fn: ast.AST, check_redactor_ast: bool) -> Q3FuncSummary:
        an = _Q3FuncAnalyzer(
            fn=fn,
            source=source,
            file_path=str(path),
            is_tool=False,
            reach_chain=(),
            constrained_params=set(),
            module_url_consts=ctx.module_url_consts.get(path),
            module_regex_consts=ctx.module_regex_consts.get(path),
            q3_ctx=ctx,
            cur_path=path,
            apply_caller_safety=False,
        )
        analyzers[(path, fn)] = an
        p_index = {p: i for i, p in enumerate(an.params)}
        guarded: dict[int, set[str]] = {}
        has_raise = False
        has_relative_to = False
        resolved_calls: list[tuple[ast.Call, tuple[Path, ast.AST]]] = []
        for n in scope_nodes(fn.body):
            if isinstance(n, ast.Raise):
                has_raise = True
            elif isinstance(n, ast.Call):
                if isinstance(n.func, ast.Attribute) and n.func.attr == "relative_to":
                    has_relative_to = True
                cal = _resolve_py_callee(n.func, path, exports, mod_imports)
                if cal is not None and cal != (path, fn):
                    resolved_calls.append((n, cal))
            elif isinstance(n, ast.Return) and n.value is not None:
                if _is_shlex_quote(n.value):
                    t = an._expr_taint(n.value)
                    if t in p_index:
                        guarded.setdefault(p_index[t], set()).add("shlex_quote")
                if _is_path_basename(n.value, an.path_obj_vars | an.resolved_path_vars):
                    t = an._expr_taint(n.value)
                    if t in p_index:
                        guarded.setdefault(p_index[t], set()).add("path_basename")
        calls_by_fn[(path, fn)] = resolved_calls

        for m in an.mitigations:
            if m.param in p_index:
                if has_raise or m.kind in ("path_basename", "shlex_quote") or (m.kind == "path_confinement" and has_relative_to):
                    guarded.setdefault(p_index[m.param], set()).add(m.kind)

        preds = _extract_predicate_guards(fn, an)
        # Also detect dict-returning validators (e.g. `return {"valid": False, ...}` inside
        # a guarded `if not (real_path == base or real_path.startswith(base + os.sep)):`)
        returns_invalid_dict = False
        for n in scope_nodes(fn.body):
            if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict):
                for k, v in zip(n.value.keys, n.value.values):
                    if _const_str(k) in ("valid", "ok", "allowed", "success") and _const_bool(v) is False:
                        returns_invalid_dict = True
                        break
        if returns_invalid_dict:
            for m in an.mitigations:
                if m.param in p_index and m.kind in ("path_confinement", "traversal_check", "allowlist", "url_host_allowlist", "private_ip_block"):
                    preds.setdefault(p_index[m.param], set()).add(m.kind)
        prev = ctx.summaries.get((path, fn))
        is_red = prev.is_redactor if (prev is not None and not check_redactor_ast) else _fn_is_redactor(fn)
        if not is_red:
            for _call, cal in resolved_calls:
                cs = ctx.summaries.get(cal)
                if cs is not None and cs.is_redactor:
                    is_red = True
                    break

        return Q3FuncSummary(
            params=list(an.params),
            guarded_params=guarded,
            predicate_params=preds,
            is_redactor=is_red,
        )

    # Pass 1: single full pass over all functions
    active_helpers: set[tuple[Path, ast.AST]] = set()
    for path, source, fn in all_fns:
        s = _summarize_one(path, source, fn, check_redactor_ast=True)
        ctx.summaries[(path, fn)] = s
        if s.guarded_params or s.predicate_params or s.is_redactor:
            active_helpers.add((path, fn))

    # Pass 1b: one transitive round ONLY for functions that call an active helper
    if active_helpers:
        for path, source, fn in all_fns:
            key = (path, fn)
            if any(cal in active_helpers for _, cal in calls_by_fn.get(key, ())):
                ctx.summaries[key] = _summarize_one(path, source, fn, check_redactor_ast=False)

    # Pass 2: collect caller argument safety reusing cached Pass 1 analyzers (zero re-parsing)
    call_arg_tags: dict[tuple[Path, ast.AST], dict[int, list[set[str]]]] = {}
    for path, _source, fn in all_fns:
        key = (path, fn)
        rcalls = calls_by_fn.get(key)
        if not rcalls:
            continue
        an = analyzers[key]
        for node, cal in rcalls:
            cal_sum = ctx.summaries.get(cal)
            if cal_sum is None or not cal_sum.params:
                continue
            for idx, _pname in enumerate(cal_sum.params):
                arg_node = _call_arg_for_param(node, idx, cal_sum.params)
                if arg_node is None:
                    continue
                tags: set[str] = set()
                t = an._expr_taint(arg_node)
                if t is None:
                    tags.add("const_arg")
                else:
                    if an._is_hardcoded_host_url(arg_node):
                        tags.add("hardcoded_url")
                    if an._expr_taint(arg_node, ignore_path_safe=True) is None:
                        tags.add("path_basename")
                    if an._expr_taint(arg_node, ignore_shell_safe=True) is None:
                        tags.add("shlex_quote")
                    for m in an._mitigations_before(node.lineno):
                        if m.param is None or m.param == t:
                            tags.add(m.kind)
                call_arg_tags.setdefault(cal, {}).setdefault(idx, []).append(tags)

    new_caller_safe: dict[tuple[Path, ast.AST], dict[int, set[str]]] = {}
    for cal, by_idx in call_arg_tags.items():
        safe_map: dict[int, set[str]] = {}
        for idx, tag_lists in by_idx.items():
            if not tag_lists:
                continue
            if all("const_arg" in tl for tl in tag_lists):
                safe_map[idx] = {"const_arg"}
            else:
                non_const = [tl for tl in tag_lists if "const_arg" not in tl]
                if non_const and all(tl for tl in non_const):
                    inter = set.intersection(*non_const)
                    if inter:
                        safe_map[idx] = inter
        if safe_map:
            new_caller_safe[cal] = safe_map
    ctx.caller_safe_params = new_caller_safe

    return ctx


def _extract_params(fn: ast.AST) -> list[str]:
    args = fn.args  # type: ignore[attr-defined]
    all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
    return [a.arg for a in all_args if a.arg not in _SKIP_PARAMS]


class _Q3FuncAnalyzer:
    """Intraprocedural taint & guard analyzer for Q3 threat classes in one Python function."""

    def __init__(
        self,
        fn: ast.AST,
        source: str,
        file_path: str,
        is_tool: bool,
        reach_chain: tuple[str, ...],
        constrained_params: set[str],
        module_url_consts: Optional[set[str]] = None,
        module_regex_consts: Optional[dict[str, str]] = None,
        q3_ctx: Optional[Q3ProjectContext] = None,
        cur_path: Optional[Path] = None,
        apply_caller_safety: bool = True,
    ) -> None:
        self.fn = fn
        self.source = source
        self.file_path = file_path
        self.params = _extract_params(fn)
        self.param_set = set(self.params)
        self.non_path_params = _extract_non_path_params(fn)
        self.constrained_params = set(constrained_params)
        self.module_url_consts: set[str] = set(module_url_consts or ())
        self.module_regex_consts: dict[str, str] = dict(module_regex_consts or {})
        self.q3_ctx = q3_ctx
        self.cur_path = cur_path
        self.tool = Tool(
            name=getattr(fn, "name", "<fn>"),
            params=self.params,
            is_mcp_tool=is_tool,
            file=file_path,
            line=getattr(fn, "lineno", 1),
            tool_reachable=bool(is_tool or reach_chain),
            reach_grade="resolved" if reach_chain else "",
            reach_chain=list(reach_chain),
        )
        # var_name -> originating param name
        self.taint: dict[str, str] = {p: p for p in self.params}
        # vars explicitly quoted for shell (shlex.quote)
        self.shell_safe_vars: set[str] = set()
        # vars sanitized via basename
        self.path_safe_vars: set[str] = set()
        # vars holding resolved/canonicalized paths (os.path.realpath / Path.resolve)
        self.resolved_path_vars: set[str] = set()
        # vars known to be pathlib.Path instances
        self.path_obj_vars: set[str] = set()
        # vars holding URLs whose scheme+host is hardcoded (only path/query tainted)
        self.hardcoded_host_vars: set[str] = set()
        # vars holding urlparse(tainted) results
        self.parsed_url_vars: dict[str, str] = {}
        # vars holding HTTP client instances (httpx.Client / AsyncClient / aiohttp.ClientSession / requests.Session)
        self.http_client_vars: set[str] = set()
        self.redirect_enabled_clients: set[str] = set()
        # vars holding sensitive data (var -> source label) or raw tracebacks
        self.secret_vars: dict[str, str] = {}
        self.error_vars: dict[str, str] = {}
        # vars holding validation result dicts/booleans: var -> list of (param, mitigation_kind)
        self.validation_result_vars: dict[str, list[tuple[str, str]]] = {}
        # mitigations discovered in this function
        self.mitigations: list[Mitigation] = []
        # Apply interprocedural caller-safety guarantees for non-tool helper functions
        if apply_caller_safety and not is_tool and q3_ctx is not None and cur_path is not None:
            safe_map = q3_ctx.caller_safe_params.get((cur_path, fn))
            if safe_map:
                for idx, tags in safe_map.items():
                    if 0 <= idx < len(self.params):
                        pname = self.params[idx]
                        if "const_arg" in tags:
                            self.taint.pop(pname, None)
                        else:
                            if "hardcoded_url" in tags:
                                self.hardcoded_host_vars.add(pname)
                            for tag in tags:
                                if tag != "hardcoded_url":
                                    self.mitigations.append(Mitigation(
                                        kind=tag,
                                        detail="caller-guarded",
                                        param=pname,
                                        line=0,
                                    ))
        self._collect_dataflow_and_guards()

    def _expr_taint(
        self,
        node: Optional[ast.AST],
        *,
        ignore_shell_safe: bool = False,
        ignore_path_safe: bool = False,
    ) -> Optional[str]:
        """Return originating param name if `node` depends on a tainted param."""
        if node is None:
            return None
        if _is_hash_digest(node):
            return None
        if ignore_shell_safe and _is_shlex_quote(node):
            return None
        if ignore_path_safe and _is_path_basename(node, self.path_obj_vars | self.resolved_path_vars):
            return None
        if isinstance(node, ast.Name):
            if ignore_shell_safe and node.id in self.shell_safe_vars:
                return None
            if ignore_path_safe and node.id in self.path_safe_vars:
                return None
            return self.taint.get(node.id)
        if isinstance(node, ast.Attribute):
            # e.g. params.cmd or req.path
            base = self._expr_taint(node.value, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
            if base:
                return base
            return None
        if isinstance(node, ast.Subscript):
            # e.g. arguments["cmd"]
            return self._expr_taint(node.value, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    t = self._expr_taint(v.value, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                    if t:
                        return t
            return None
        if isinstance(node, ast.BinOp):
            return (
                self._expr_taint(node.left, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                or self._expr_taint(node.right, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
            )
        if isinstance(node, ast.Call):
            if ignore_shell_safe and _is_shlex_quote(node):
                return None
            # Handle dict.get("k"), str.format(...), str.strip(), os.path.join(...), Path(...)
            if isinstance(node.func, ast.Attribute):
                base_t = self._expr_taint(node.func.value, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                if base_t:
                    return base_t
            for a in node.args:
                t = self._expr_taint(a, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                if t:
                    return t
            for kw in node.keywords:
                t = self._expr_taint(kw.value, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                if t:
                    return t
            return None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for el in node.elts:
                t = self._expr_taint(el, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                if t:
                    return t
            return None
        if isinstance(node, ast.IfExp):
            return (
                self._expr_taint(node.body, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                or self._expr_taint(node.orelse, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
            )
        if isinstance(node, ast.BoolOp):
            for v in node.values:
                t = self._expr_taint(v, ignore_shell_safe=ignore_shell_safe, ignore_path_safe=ignore_path_safe)
                if t:
                    return t
            return None
        return None

    def _is_path_obj(self, node: ast.AST) -> bool:
        """True if `node` is plausibly a pathlib.Path instance (not an arbitrary str/SDK object)."""
        if isinstance(node, ast.Name):
            return node.id in self.path_obj_vars or node.id in self.resolved_path_vars
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return True
        if isinstance(node, ast.Call):
            ch = _attr_chain(node.func)
            if ch in ("Path", "pathlib.Path", "PurePath", "PosixPath", "WindowsPath"):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                "resolve", "expanduser", "with_suffix", "with_name", "joinpath", "parent"
            ):
                return True
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            return True
        return False

    def _is_hardcoded_host_url(self, node: ast.AST) -> bool:
        """True if `node` is a URL string with a hardcoded scheme+host (only path/query tainted)."""
        if isinstance(node, ast.Name) and (node.id in self.hardcoded_host_vars or node.id in self.module_url_consts):
            return True
        if isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
            prefix = _const_str(first)
            if prefix and _HARDCODED_HOST_RE.match(prefix):
                return True
            if isinstance(first, ast.FormattedValue) and isinstance(first.value, ast.Name):
                if first.value.id in self.module_url_consts or first.value.id in self.hardcoded_host_vars:
                    return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = _const_str(node.left)
            if left and _HARDCODED_HOST_RE.match(left):
                return True
            if isinstance(node.left, ast.Name) and (
                node.left.id in self.module_url_consts or node.left.id in self.hardcoded_host_vars
            ):
                return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            tmpl = _const_str(node.func.value)
            if tmpl and _HARDCODED_HOST_RE.match(tmpl):
                return True
        return False

    def _resolve_callee(self, func_node: ast.AST) -> Optional[tuple[Path, ast.AST]]:
        if self.q3_ctx is None or self.cur_path is None:
            return None
        return _resolve_py_callee(
            func_node, self.cur_path, self.q3_ctx.exports, self.q3_ctx.mod_imports, self.q3_ctx.class_methods
        )

    def _is_redaction_call(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        chain = _attr_chain(node.func)
        last = chain.split(".")[-1] if chain else ""
        if _REDACT_FN_RE.search(last):
            return True
        cal = self._resolve_callee(node.func)
        if cal is not None and self.q3_ctx is not None:
            cal_sum = self.q3_ctx.summaries.get(cal)
            if cal_sum is not None and cal_sum.is_redactor:
                return True
        return False

    def _secret_source(self, node: Optional[ast.AST]) -> Optional[str]:
        """Return a sensitive-data source label if `node` reads secrets/env/sensitive files."""
        if node is None or self._is_redaction_call(node):
            return None
        if isinstance(node, ast.Name):
            return self.secret_vars.get(node.id)
        # Whole os.environ
        if isinstance(node, ast.Attribute) and _attr_chain(node) == "os.environ":
            return "os.environ"
        # os.environ["SECRET_KEY"]
        if isinstance(node, ast.Subscript) and _attr_chain(node.value) == "os.environ":
            key = _const_str(node.slice)
            if key and _SECRET_ENV_KEY_RE.search(key):
                return f"env:{key}"
            return None
        if isinstance(node, ast.Call):
            chain = _attr_chain(node.func)
            # os.environ.copy() / dict(os.environ)
            if chain in ("os.environ.copy", "os.environ.items"):
                return "os.environ"
            if chain in ("os.getenv", "os.environ.get", "getenv") and node.args:
                key = _const_str(node.args[0])
                if key and _SECRET_ENV_KEY_RE.search(key):
                    return f"env:{key}"
                return None
            # Reading a hardcoded sensitive file: open(".env").read() / Path("~/.ssh/id_rsa").read_text()
            if chain in ("open", "io.open", "Path", "pathlib.Path") and node.args:
                p = _const_str(node.args[0])
                if p and _SENSITIVE_FILE_RE.search(p):
                    return f"secret_file:{p}"
            # Passing env=os.environ.copy() to subprocess.run(...) does not make the
            # returned CompletedProcess object equal to os.environ.
            last_call = chain.split(".")[-1] if chain else ""
            if last_call in _PROCESS_CALL_NAMES:
                return None
            if isinstance(node.func, ast.Attribute):
                s = self._secret_source(node.func.value)
                if s:
                    return s
            for a in node.args:
                s = self._secret_source(a)
                if s:
                    return s
            for kw in node.keywords:
                if kw.arg == "env":
                    continue
                s = self._secret_source(kw.value)
                if s:
                    return s
            return None
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    s = self._secret_source(v.value)
                    if s:
                        return s
            return None
        if isinstance(node, ast.BinOp):
            return self._secret_source(node.left) or self._secret_source(node.right)
        if isinstance(node, ast.Dict):
            for v in node.values:
                s = self._secret_source(v)
                if s:
                    return s
            return None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for el in node.elts:
                s = self._secret_source(el)
                if s:
                    return s
            return None
        return None

    def _error_source(self, node: Optional[ast.AST]) -> Optional[str]:
        """Return an error/traceback source label if `node` exposes raw stack traces."""
        if node is None or self._is_redaction_call(node):
            return None
        if isinstance(node, ast.Name):
            return self.error_vars.get(node.id)
        if isinstance(node, ast.Call):
            chain = _attr_chain(node.func)
            if chain in ("traceback.format_exc", "traceback.format_exception", "traceback.format_stack", "format_exc"):
                return chain
            if isinstance(node.func, ast.Attribute):
                e = self._error_source(node.func.value)
                if e:
                    return e
            for a in node.args:
                e = self._error_source(a)
                if e:
                    return e
            for kw in node.keywords:
                e = self._error_source(kw.value)
                if e:
                    return e
            return None
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    e = self._error_source(v.value)
                    if e:
                        return e
            return None
        if isinstance(node, ast.BinOp):
            return self._error_source(node.left) or self._error_source(node.right)
        if isinstance(node, ast.Dict):
            for v in node.values:
                e = self._error_source(v)
                if e:
                    return e
            return None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for el in node.elts:
                e = self._error_source(el)
                if e:
                    return e
            return None
        return None

    def _collect_dataflow_and_guards(self) -> None:
        for node in scope_nodes(self.fn.body):
            # Track simple assignments: x = expr
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        if _is_shlex_quote(node.value):
                            self.shell_safe_vars.add(tgt.id)
                            self.taint.pop(tgt.id, None)
                            raw_t = self._expr_taint(node.value, ignore_shell_safe=False)
                            if raw_t:
                                self.mitigations.append(Mitigation(
                                    kind="shlex_quote",
                                    detail=f"shlex.quote({raw_t})",
                                    param=raw_t,
                                    line=node.lineno,
                                ))
                        elif _is_path_basename(node.value, self.path_obj_vars | self.resolved_path_vars):
                            self.path_safe_vars.add(tgt.id)
                            raw_t = self._expr_taint(node.value)
                            if raw_t:
                                self.taint[tgt.id] = raw_t
                                self.mitigations.append(Mitigation(
                                    kind="path_basename",
                                    detail=_snippet(self.source, node.value),
                                    param=raw_t,
                                    line=node.lineno,
                                ))
                        else:
                            t = self._expr_taint(node.value)
                            if t:
                                self.taint[tgt.id] = t
                                self.shell_safe_vars.discard(tgt.id)
                                if self._expr_taint(node.value, ignore_path_safe=True) is None:
                                    self.path_safe_vars.add(tgt.id)
                                else:
                                    self.path_safe_vars.discard(tgt.id)
                                if _is_path_resolve_call(node.value):
                                    self.resolved_path_vars.add(tgt.id)
                                if self._is_path_obj(node.value):
                                    self.path_obj_vars.add(tgt.id)
                                if self._is_hardcoded_host_url(node.value):
                                    self.hardcoded_host_vars.add(tgt.id)
                                else:
                                    self.hardcoded_host_vars.discard(tgt.id)
                                if isinstance(node.value, ast.Call) and _attr_chain(node.value.func) in (
                                    "urllib.parse.urlparse", "urlparse", "urllib.parse.urlsplit", "urlsplit"
                                ):
                                    self.parsed_url_vars[tgt.id] = t
                            sec = self._secret_source(node.value)
                            if sec:
                                self.secret_vars[tgt.id] = sec
                            elif self._is_redaction_call(node.value):
                                self.secret_vars.pop(tgt.id, None)
                                self.error_vars.pop(tgt.id, None)
                            err_s = self._error_source(node.value)
                            if err_s:
                                self.error_vars[tgt.id] = err_s
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                if _is_shlex_quote(node.value):
                    self.shell_safe_vars.add(node.target.id)
                    self.taint.pop(node.target.id, None)
                else:
                    t = self._expr_taint(node.value)
                    if t:
                        self.taint[node.target.id] = t
                        self.shell_safe_vars.discard(node.target.id)

            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and isinstance(node.value, ast.Call):
                        self._record_http_client_var(tgt.id, node.value)
                        if self.q3_ctx is not None:
                            cal = self._resolve_callee(node.value.func)
                            if cal is not None:
                                cal_sum = self.q3_ctx.summaries.get(cal)
                                if cal_sum is not None and cal_sum.predicate_params:
                                    guards_for_var: list[tuple[str, str]] = []
                                    for idx, kinds in cal_sum.predicate_params.items():
                                        arg_node = _call_arg_for_param(node.value, idx, cal_sum.params)
                                        t = self._expr_taint(arg_node) if arg_node is not None else None
                                        if t:
                                            for k in kinds:
                                                guards_for_var.append((t, k))
                                    if guards_for_var:
                                        self.validation_result_vars[tgt.id] = guards_for_var
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call):
                        self._record_http_client_var(item.optional_vars.id, item.context_expr)

            # Guard detection inside `if` statements
            if isinstance(node, ast.If):
                self._inspect_if_guard(node)

            # Standalone confinement call: `resolved.relative_to(base)` (raises ValueError on escape)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "relative_to":
                t = self._expr_taint(node.func.value)
                if t:
                    self.mitigations.append(Mitigation(
                        kind="path_confinement",
                        detail=_snippet(self.source, node),
                        param=t,
                        line=node.lineno,
                    ))

            # Interprocedural validator/sanitizer call: `validate_path(p)` / `safe = validate_path(p)`
            if isinstance(node, ast.Call) and self.q3_ctx is not None:
                cal = self._resolve_callee(node.func)
                if cal is not None:
                    cal_sum = self.q3_ctx.summaries.get(cal)
                    if cal_sum is not None and cal_sum.guarded_params:
                        callee_name = getattr(cal[1], "name", "helper")
                        for idx, kinds in cal_sum.guarded_params.items():
                            arg_node = _call_arg_for_param(node, idx, cal_sum.params)
                            if arg_node is None:
                                continue
                            t = self._expr_taint(arg_node)
                            if t:
                                for k in kinds:
                                    self.mitigations.append(Mitigation(
                                        kind=k,
                                        detail=f"via {callee_name}()",
                                        param=t,
                                        line=node.lineno,
                                    ))

    @staticmethod
    def _extract_guard_clauses(test: ast.AST, body_rejects: bool) -> list[tuple[ast.AST, bool]]:
        """Decompose compound boolean `if` tests into individual enforced guard clauses.

        Returns `(clause, is_rejecting)` pairs:
        - When the `if` body rejects (`return`/`raise`), `A or B` enforces both `not A` and
          `not B`, and `not (A and B)` enforces `not A` and `not B` (De Morgan).
        - When the `if` body does not reject (positive branch), `A and B` enforces both `A`
          and `B` inside the guarded body.
        """
        if body_rejects:
            if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
                out: list[tuple[ast.AST, bool]] = []
                for v in test.values:
                    out.extend(_Q3FuncAnalyzer._extract_guard_clauses(v, True))
                return out
            if (
                isinstance(test, ast.UnaryOp)
                and isinstance(test.op, ast.Not)
                and isinstance(test.operand, ast.BoolOp)
                and isinstance(test.operand.op, ast.And)
            ):
                out = []
                for v in test.operand.values:
                    neg_v = ast.UnaryOp(op=ast.Not(), operand=v)
                    out.extend(_Q3FuncAnalyzer._extract_guard_clauses(neg_v, True))
                return out
            return [(test, True)]
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            out = []
            for v in test.values:
                out.extend(_Q3FuncAnalyzer._extract_guard_clauses(v, False))
            return out
        return [(test, False)]

    @staticmethod
    def _is_allowlist_container(comp: ast.AST) -> bool:
        if isinstance(comp, (ast.Set, ast.List, ast.Tuple)):
            return True
        if isinstance(comp, ast.Call) and _attr_chain(comp.func) in ("frozenset", "set", "tuple") and len(comp.args) == 1:
            return isinstance(comp.args[0], (ast.Set, ast.List, ast.Tuple))
        if isinstance(comp, ast.Name):
            return comp.id.isupper() or any(w in comp.id.lower() for w in ("allow", "valid", "safe", "whitelist"))
        return False

    def _inspect_if_guard(self, node: ast.If) -> None:
        test = node.test
        body_rejects = _if_body_rejects(node.body)

        # 6. Traversal check: `if ".." in p or os.path.isabs(p):` (evaluated on full test)
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            has_dotdot: Optional[str] = None
            has_isabs: Optional[str] = None
            for v in test.values:
                if (
                    isinstance(v, ast.Compare)
                    and len(v.ops) == 1
                    and isinstance(v.ops[0], ast.In)
                    and _const_str(v.left) == ".."
                ):
                    has_dotdot = self._expr_taint(v.comparators[0])
                elif isinstance(v, ast.Call):
                    ch = _attr_chain(v.func)
                    if ch in ("os.path.isabs", "isabs") and v.args:
                        has_isabs = self._expr_taint(v.args[0])
                    elif isinstance(v.func, ast.Attribute) and v.func.attr == "startswith" and v.args:
                        if _const_str(v.args[0]) in ("/", "\\"):
                            has_isabs = self._expr_taint(v.func.value)
                    elif isinstance(v.func, ast.Attribute) and v.func.attr == "is_absolute":
                        has_isabs = self._expr_taint(v.func.value)
            if has_dotdot and has_isabs and has_dotdot == has_isabs:
                self.mitigations.append(Mitigation(
                    kind="traversal_check",
                    detail=_snippet(self.source, test),
                    param=has_dotdot,
                    line=node.lineno,
                ))

        for clause, is_rejecting in self._extract_guard_clauses(test, body_rejects):
            self._inspect_guard_clause(clause, is_rejecting, node.lineno)

    def _inspect_guard_clause(self, test: ast.AST, is_rejecting: bool, lineno: int) -> None:
        negated = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
        inner = test.operand if negated else test

        # 1. Allowlist: `if param not in ALLOWED: return/raise` or `if param in ALLOWED: ...`
        if isinstance(inner, ast.Compare) and len(inner.ops) == 1 and isinstance(inner.ops[0], (ast.In, ast.NotIn)):
            op = inner.ops[0]
            if is_rejecting:
                is_allow = (isinstance(op, ast.NotIn) and not negated) or (isinstance(op, ast.In) and negated)
            else:
                is_allow = (isinstance(op, ast.In) and not negated) or (isinstance(op, ast.NotIn) and negated)
            if is_allow:
                # 7. SSRF guard: parsed.hostname in/not in ALLOWED_HOSTS or urlparse(u).hostname in ...
                left = inner.left
                if isinstance(left, ast.Attribute) and left.attr in ("hostname", "netloc", "host"):
                    if isinstance(left.value, ast.Name) and left.value.id in self.parsed_url_vars:
                        t_host = self.parsed_url_vars[left.value.id]
                    else:
                        t_host = self._expr_taint(left.value)
                    if t_host:
                        self.mitigations.append(Mitigation(
                            kind="url_host_allowlist",
                            detail=_snippet(self.source, test),
                            param=t_host,
                            line=lineno,
                        ))
                t = self._expr_taint(inner.left)
                if t and self._is_allowlist_container(inner.comparators[0]):
                    self.mitigations.append(Mitigation(
                        kind="allowlist",
                        detail=_snippet(self.source, test),
                        param=t,
                        line=lineno,
                    ))

        # 2. Strict regex guard: `if not re.fullmatch(r"^[a-zA-Z0-9_-]+$", param):`
        call = inner
        if isinstance(call, ast.Call):
            chain = _attr_chain(call.func)
            if chain in ("re.fullmatch", "re.match") and len(call.args) >= 2:
                pat = _const_str(call.args[0])
                t = self._expr_taint(call.args[1])
                rkind = _strict_regex_kind(pat, fullmatch=(chain == "re.fullmatch")) if pat else None
                if rkind and t:
                    self.mitigations.append(Mitigation(
                        kind=rkind,
                        detail=f"{chain}({pat!r}, {t})",
                        param=t,
                        line=lineno,
                    ))
            # Compiled module-level regex: `ID_RE.fullmatch(x)` / `ID_RE.match(x)`
            if (
                isinstance(call.func, ast.Attribute)
                and call.func.attr in ("fullmatch", "match")
                and call.args
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id in self.module_regex_consts
            ):
                pat = self.module_regex_consts[call.func.value.id]
                t = self._expr_taint(call.args[0])
                rkind = _strict_regex_kind(pat, fullmatch=(call.func.attr == "fullmatch"))
                if rkind and t:
                    self.mitigations.append(Mitigation(
                        kind=rkind,
                        detail=f"{call.func.value.id}.{call.func.attr}({t})",
                        param=t,
                        line=lineno,
                    ))
            # Interprocedural boolean predicate guard: `if not is_valid_id(x): return/raise`
            if self.q3_ctx is not None:
                cal = self._resolve_callee(call.func)
                if cal is not None:
                    cal_sum = self.q3_ctx.summaries.get(cal)
                    if cal_sum is not None and cal_sum.predicate_params:
                        callee_name = getattr(cal[1], "name", "helper")
                        for idx, kinds in cal_sum.predicate_params.items():
                            arg_node = _call_arg_for_param(call, idx, cal_sum.params)
                            if arg_node is None:
                                continue
                            t = self._expr_taint(arg_node)
                            if t:
                                for k in kinds:
                                    self.mitigations.append(Mitigation(
                                        kind=k,
                                        detail=f"via {callee_name}()",
                                        param=t,
                                        line=lineno,
                                    ))
            # 3. Path confinement: `resolved.is_relative_to(base)`
            if isinstance(call.func, ast.Attribute) and call.func.attr == "is_relative_to":
                t = self._expr_taint(call.func.value)
                if t:
                    self.mitigations.append(Mitigation(
                        kind="path_confinement",
                        detail=_snippet(self.source, call),
                        param=t,
                        line=lineno,
                    ))
            # 4. Path confinement: `if not resolved.startswith(base): raise`
            # Ignore positive denylists like `if abs_path.startswith(restricted): return False`
            if isinstance(call.func, ast.Attribute) and call.func.attr == "startswith" and call.args:
                if negated or not is_rejecting:
                    recv = call.func.value
                    # Unwrap str(resolved)
                    if isinstance(recv, ast.Call) and _attr_chain(recv.func) == "str" and recv.args:
                        recv = recv.args[0]
                    is_resolved = (
                        (isinstance(recv, ast.Name) and recv.id in self.resolved_path_vars)
                        or _is_path_resolve_call(recv)
                    )
                    t = self._expr_taint(recv)
                    if t and is_resolved:
                        self.mitigations.append(Mitigation(
                            kind="path_confinement",
                            detail=_snippet(self.source, call),
                            param=t,
                            line=lineno,
                        ))

        # 4b. Exact-or-prefix path confinement: `if not (real_path == base or real_path.startswith(base + os.sep)):`
        if is_rejecting and negated and isinstance(inner, ast.BoolOp) and isinstance(inner.op, ast.Or):
            for branch in inner.values:
                if isinstance(branch, ast.Call) and isinstance(branch.func, ast.Attribute) and branch.func.attr == "startswith" and branch.args:
                    recv = branch.func.value
                    if isinstance(recv, ast.Call) and _attr_chain(recv.func) == "str" and recv.args:
                        recv = recv.args[0]
                    is_resolved = (
                        (isinstance(recv, ast.Name) and recv.id in self.resolved_path_vars)
                        or _is_path_resolve_call(recv)
                    )
                    t = self._expr_taint(recv)
                    if is_resolved and t:
                        self.mitigations.append(Mitigation(
                            kind="path_confinement",
                            detail=_snippet(self.source, test),
                            param=t,
                            line=lineno,
                        ))

        # 5. Path confinement: `os.path.commonpath([base, resolved]) == base`
        if isinstance(inner, ast.Compare) and isinstance(inner.left, ast.Call):
            if _attr_chain(inner.left.func) in ("os.path.commonpath", "commonpath"):
                t = self._expr_taint(inner.left)
                if t:
                    self.mitigations.append(Mitigation(
                        kind="path_confinement",
                        detail=_snippet(self.source, test),
                        param=t,
                        line=lineno,
                    ))

        # 8. SSRF guard: ipaddress.ip_address(...).is_private / is_loopback / is_link_local
        src_test = _snippet(self.source, test, max_len=200)
        if any(tok in src_test for tok in (".is_private", ".is_loopback", ".is_link_local", ".is_reserved", "ip_address(")):
            t = self._expr_taint(test)
            self.mitigations.append(Mitigation(
                kind="private_ip_block",
                detail=src_test,
                param=t,
                line=lineno,
            ))

        # 9. Dict/bool validator result check: `if not res["valid"]: return/raise` or `if not res.get("valid"): return/raise`
        if is_rejecting and negated and self.validation_result_vars:
            vname: Optional[str] = None
            if isinstance(inner, ast.Subscript) and isinstance(inner.value, ast.Name):
                if _const_str(inner.slice) in ("valid", "ok", "allowed", "success"):
                    vname = inner.value.id
            elif isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr == "get":
                if isinstance(inner.func.value, ast.Name) and inner.args and _const_str(inner.args[0]) in ("valid", "ok", "allowed", "success"):
                    vname = inner.func.value.id
            elif isinstance(inner, ast.Name):
                vname = inner.id
            if vname and vname in self.validation_result_vars:
                for param_t, mkind in self.validation_result_vars[vname]:
                    self.mitigations.append(Mitigation(
                        kind=mkind,
                        detail=f"via {vname}",
                        param=param_t,
                        line=lineno,
                    ))

    def _mitigations_before(self, line: int) -> list[Mitigation]:
        return [m for m in self.mitigations if m.line is None or m.line <= line]

    def _make_candidate(
        self,
        cwe: str,
        sink_kind: str,
        target: str,
        subcommand: Optional[str],
        role: Role,
        param: Optional[str],
        expr_node: ast.AST,
        line: int,
        extra_mitigations: Optional[list[Mitigation]] = None,
    ) -> Candidate:
        argv = [
            ArgvElem(index=0, is_literal=True, literal_value=target, src=target),
            ArgvElem(
                index=1,
                is_literal=False,
                tainted=True,
                source_param=param,
                role=role,
                src=_snippet(self.source, expr_node),
            ),
        ]
        site = ExecSite(
            kind=sink_kind,
            binary=target,
            binary_dynamic=False,
            argv=argv,
            file=self.file_path,
            line=line,
        )
        mitigs = self._mitigations_before(line)
        if extra_mitigations:
            mitigs.extend(extra_mitigations)
        return Candidate(
            tool=self.tool,
            site=site,
            subcommand=subcommand,
            mitigations=mitigs,
            constrained_params=self.constrained_params,
            cwe=cwe,
        )

    def _check_cwe78(self, call: ast.Call) -> Optional[Candidate]:
        chain = _attr_chain(call.func)
        last = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")

        # 1. os.system(cmd) / os.popen(cmd)
        if chain in ("os.system", "os.popen") and call.args:
            cmd_node = call.args[0]
            raw_t = self._expr_taint(cmd_node, ignore_shell_safe=False)
            eff_t = self._expr_taint(cmd_node, ignore_shell_safe=True)
            if raw_t:
                extra = []
                if eff_t is None:
                    extra.append(Mitigation(kind="shlex_quote", detail="shlex.quote applied", param=raw_t, line=call.lineno))
                return self._make_candidate(
                    "CWE-78", chain, "shell", None, Role.SHELL_CMD, raw_t, cmd_node, call.lineno, extra
                )

        # 2. asyncio.create_subprocess_shell(cmd, ...)
        if last == "create_subprocess_shell" and call.args:
            cmd_node = call.args[0]
            raw_t = self._expr_taint(cmd_node, ignore_shell_safe=False)
            eff_t = self._expr_taint(cmd_node, ignore_shell_safe=True)
            if raw_t:
                extra = []
                if eff_t is None:
                    extra.append(Mitigation(kind="shlex_quote", detail="shlex.quote applied", param=raw_t, line=call.lineno))
                return self._make_candidate(
                    "CWE-78", "asyncio.create_subprocess_shell", "shell", None, Role.SHELL_CMD, raw_t, cmd_node, call.lineno, extra
                )

        # 3. subprocess.*(..., shell=True)
        is_subproc = (
            (last in _SUBPROCESS_CALLS and ("subprocess" in chain or last == "Popen" or isinstance(call.func, ast.Name)))
        )
        if is_subproc and call.args:
            shell_true = any(
                kw.arg == "shell" and _const_bool(kw.value) is True
                for kw in call.keywords
            )
            cmd_node = call.args[0]
            if shell_true:
                raw_t = self._expr_taint(cmd_node, ignore_shell_safe=False)
                eff_t = self._expr_taint(cmd_node, ignore_shell_safe=True)
                if raw_t:
                    extra = []
                    if eff_t is None:
                        extra.append(Mitigation(kind="shlex_quote", detail="shlex.quote applied", param=raw_t, line=call.lineno))
                    return self._make_candidate(
                        "CWE-78", f"subprocess.{last}(shell=True)", "shell", None, Role.SHELL_CMD, raw_t, cmd_node, call.lineno, extra
                    )
            # 4. subprocess.*(["sh", "-c", tainted_cmd])
            if isinstance(cmd_node, (ast.List, ast.Tuple)) and len(cmd_node.elts) >= 3:
                b0 = _const_str(cmd_node.elts[0])
                b1 = _const_str(cmd_node.elts[1])
                if b0 and b0.split("/")[-1] in _SHELL_BINARIES and b1 in _SHELL_C_FLAGS:
                    shell_arg = cmd_node.elts[2]
                    raw_t = self._expr_taint(shell_arg, ignore_shell_safe=False)
                    eff_t = self._expr_taint(shell_arg, ignore_shell_safe=True)
                    if raw_t:
                        extra = []
                        if eff_t is None:
                            extra.append(Mitigation(kind="shlex_quote", detail="shlex.quote applied", param=raw_t, line=call.lineno))
                        return self._make_candidate(
                            "CWE-78", f"subprocess.{last}({b0} {b1})", "shell", None, Role.SHELL_CMD, raw_t, shell_arg, call.lineno, extra
                        )

        return None

    def _check_cwe22(self, call: ast.Call) -> Optional[Candidate]:
        chain = _attr_chain(call.func)

        # 1. open(path, mode=...) / io.open(path, mode=...)
        if chain in ("open", "io.open", "builtins.open") and call.args:
            path_node = call.args[0]
            t = self._expr_taint(path_node)
            if t and t not in self.non_path_params:
                mode = _const_str(call.args[1]) if len(call.args) >= 2 else None
                for kw in call.keywords:
                    if kw.arg == "mode":
                        mode = _const_str(kw.value)
                op = "write" if _is_write_mode(mode) else "read"
                extra = []
                if self._expr_taint(path_node, ignore_path_safe=True) is None:
                    extra.append(Mitigation(kind="path_basename", detail="basename applied", param=t, line=call.lineno))
                return self._make_candidate(
                    "CWE-22", chain, "filesystem", op, Role.PATH_ARG, t, path_node, call.lineno, extra
                )

        # 2. os.* and shutil.* filesystem sinks
        if chain in _PY_FS_READ_CALLS and call.args:
            path_node = call.args[0]
            t = self._expr_taint(path_node)
            if t and t not in self.non_path_params:
                extra = []
                if self._expr_taint(path_node, ignore_path_safe=True) is None:
                    extra.append(Mitigation(kind="path_basename", detail="basename applied", param=t, line=call.lineno))
                return self._make_candidate(
                    "CWE-22", chain, "filesystem", "read", Role.PATH_ARG, t, path_node, call.lineno, extra
                )
        if chain in _PY_FS_WRITE_CALLS and call.args:
            for arg_node in call.args[:2]:
                t = self._expr_taint(arg_node)
                if t and t not in self.non_path_params:
                    extra = []
                    if self._expr_taint(arg_node, ignore_path_safe=True) is None:
                        extra.append(Mitigation(kind="path_basename", detail="basename applied", param=t, line=call.lineno))
                    return self._make_candidate(
                        "CWE-22", chain, "filesystem", "write", Role.PATH_ARG, t, arg_node, call.lineno, extra
                    )

        # 3. pathlib.Path(...).read_text() / write_text() / unlink() / open() / ...
        # Require receiver to be a pathlib.Path expression/var (avoids str.replace / container.rename FPs)
        if isinstance(call.func, ast.Attribute):
            attr = call.func.attr
            recv = call.func.value
            if (attr in _PY_PATH_READ_METHODS or attr in _PY_PATH_WRITE_METHODS or attr == "open") and self._is_path_obj(recv):
                t = self._expr_taint(recv)
                if t and t not in self.non_path_params:
                    if attr == "open":
                        mode = _const_str(call.args[0]) if call.args else None
                        for kw in call.keywords:
                            if kw.arg == "mode":
                                mode = _const_str(kw.value)
                        op = "write" if _is_write_mode(mode) else "read"
                    else:
                        op = "write" if attr in _PY_PATH_WRITE_METHODS else "read"
                    extra = []
                    if self._expr_taint(recv, ignore_path_safe=True) is None:
                        extra.append(Mitigation(kind="path_basename", detail="basename applied", param=t, line=call.lineno))
                    return self._make_candidate(
                        "CWE-22", f"Path.{attr}", "filesystem", op, Role.PATH_ARG, t, recv, call.lineno, extra
                    )

        return None

    def _check_cwe918(self, call: ast.Call) -> Optional[Candidate]:
        chain = _attr_chain(call.func)
        url_node: Optional[ast.AST] = None
        sink_kind: Optional[str] = None

        # 1. urllib.request.urlopen(url) / Request(url)
        if chain in _PY_URLLIB_SINKS and call.args:
            url_node = call.args[0]
            sink_kind = chain

        # 2. requests.get/post/... / httpx.get/post/... / aiohttp / session.get/post/...
        elif isinstance(call.func, ast.Attribute) and call.func.attr in _PY_HTTP_METHODS:
            method = call.func.attr
            parts = chain.split(".")
            root_raw = parts[0] if parts else ""
            root_name = root_raw.lower()
            is_known_http_mod = len(parts) == 2 and root_name in _PY_HTTP_MODULES
            is_tracked_client = len(parts) == 2 and root_raw in self.http_client_vars
            is_http_client_var = len(parts) == 2 and root_name in _PY_HTTP_CLIENT_EXACT
            if is_known_http_mod or is_tracked_client or is_http_client_var:
                if method == "request":
                    # requests.request(method, url)
                    url_node = call.args[1] if len(call.args) >= 2 else None
                else:
                    url_node = call.args[0] if call.args else None
                if url_node is None:
                    for kw in call.keywords:
                        if kw.arg == "url":
                            url_node = kw.value
                            break
                # For generic client/session.get(x), require url-like param/expression
                # (avoids dict/cache/SDK .get(id) FPs). Tracked httpx/aiohttp clients skip heuristic.
                if url_node is not None and is_http_client_var and not (is_known_http_mod or is_tracked_client):
                    arg_src = _snippet(self.source, url_node)
                    t_tmp = self._expr_taint(url_node) or ""
                    if not (_PY_URL_HINT_RE.search(arg_src) or _PY_URL_HINT_RE.search(t_tmp) or "http" in arg_src.lower()):
                        url_node = None
                sink_kind = chain

        if url_node is None or sink_kind is None:
            return None

        # Precision rule: skip URLs with hardcoded scheme+host (only path/query tainted)
        if self._is_hardcoded_host_url(url_node):
            return None

        t = self._expr_taint(url_node)
        if not t:
            return None

        # SSRF v2: detect explicit redirect-following (follow_redirects=True / allow_redirects=True)
        # which bypasses pre-request URL allowlist / private-IP checks via 302 redirect.
        redir_val = self._redirect_kw_bool(call)
        root_raw_call = chain.split(".")[0] if chain else ""
        if redir_val is True or (redir_val is None and root_raw_call in self.redirect_enabled_clients):
            subcmd: Optional[str] = "redirect_bypass"
        else:
            subcmd = None

        return self._make_candidate(
            "CWE-918", sink_kind, "http", subcmd, Role.URL_ARG, t, url_node, call.lineno
        )

    @staticmethod
    def _redirect_kw_bool(call: ast.Call) -> Optional[bool]:
        for kw in call.keywords:
            if kw.arg in ("follow_redirects", "allow_redirects"):
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
                    return kw.value.value
        return None

    def _record_http_client_var(self, var_name: str, call: ast.Call) -> None:
        ch = _attr_chain(call.func)
        if ch in (
            "httpx.Client", "httpx.AsyncClient",
            "aiohttp.ClientSession", "requests.Session", "requests.session",
            "Client", "AsyncClient", "ClientSession",
        ):
            self.http_client_vars.add(var_name)
            if self._redirect_kw_bool(call) is True:
                self.redirect_enabled_clients.add(var_name)

    def _check_info_leak(self, ret: ast.Return) -> list[Candidate]:
        if ret.value is None:
            return []
        out: list[Candidate] = []
        sec = self._secret_source(ret.value)
        if sec:
            target = "secret_file" if sec.startswith("secret_file:") else "env"
            out.append(self._make_candidate(
                "CWE-200", "return", target, None, Role.SECRET_LEAK, sec, ret.value, ret.lineno
            ))
        err_s = self._error_source(ret.value)
        if err_s:
            out.append(self._make_candidate(
                "CWE-209", "return", "traceback", None, Role.ERROR_LEAK, err_s, ret.value, ret.lineno
            ))
        return out

    def run(self) -> list[Candidate]:
        out: list[Candidate] = []
        for node in scope_nodes(self.fn.body):
            if isinstance(node, ast.Call):
                c78 = self._check_cwe78(node)
                if c78 is not None:
                    out.append(c78)
                c22 = self._check_cwe22(node)
                if c22 is not None:
                    out.append(c22)
                c918 = self._check_cwe918(node)
                if c918 is not None:
                    out.append(c918)
            elif isinstance(node, ast.Return):
                out.extend(self._check_info_leak(node))
        return out


def scan_function_q3(
    fn: ast.AST,
    source: str,
    file_path: str,
    is_tool: bool,
    reach_chain: tuple[str, ...],
    constrained_params: set[str],
    module_url_consts: Optional[set[str]] = None,
    q3_ctx: Optional[Q3ProjectContext] = None,
    cur_path: Optional[Path] = None,
) -> list[Candidate]:
    """Extract Q3 (CWE-78, CWE-22, CWE-918, CWE-200/209) candidates for one function."""
    mod_urls = module_url_consts
    mod_regexes = None
    if q3_ctx is not None and cur_path is not None:
        mod_urls = q3_ctx.module_url_consts.get(cur_path, mod_urls)
        mod_regexes = q3_ctx.module_regex_consts.get(cur_path)
    return _Q3FuncAnalyzer(
        fn=fn,
        source=source,
        file_path=file_path,
        is_tool=is_tool,
        reach_chain=reach_chain,
        constrained_params=constrained_params,
        module_url_consts=mod_urls,
        module_regex_consts=mod_regexes,
        q3_ctx=q3_ctx,
        cur_path=cur_path,
    ).run()
