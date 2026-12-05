"""Q3 static extractors for Python MCP servers: CWE-78, CWE-22, CWE-918, CWE-200/209.

Reuses the shared Candidate / ExecSite / Tool / Mitigation pipeline and cross-file
tool reachability from python_backend.py / python_reach.py.
Standard library only.
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate
from .python_reach import FUNCTIONS, scope_nodes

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
_PY_URLLIB_SINKS = {"urllib.request.urlopen", "urlopen", "urllib.request.Request"}
_HARDCODED_HOST_RE = re.compile(r"^https?://[^/\s{}$]+/", re.IGNORECASE)

_SECRET_ENV_KEY_RE = re.compile(
    r"(SECRET|TOKEN|API_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY|ACCESS_?KEY|DATABASE_?URL)",
    re.IGNORECASE,
)
_SENSITIVE_FILE_RE = re.compile(
    r"(^|/)(\.env(\.[a-z0-9_-]+)?|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow|\.npmrc|\.netrc)$",
    re.IGNORECASE,
)
_REDACT_FN_RE = re.compile(r"(redact|mask|sanitize|scrub|filter_env|safe_env)", re.IGNORECASE)

# Regex that admits only safe identifier/filename characters (no shell metachars or spaces)
_STRICT_SAFE_REGEX_RE = re.compile(
    r"^\^?\\?A?\[?[a-zA-Z0-9_.\-\\w\\d]+\]?[*+?{0-9,}]*\$?\\?Z?$"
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
    seg = ast.get_source_segment(source, node)
    if not seg:
        return ""
    s = " ".join(seg.split())
    return s if len(s) <= max_len else s[: max_len - 3] + "..."


def _is_shlex_quote(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    chain = _attr_chain(node.func)
    return chain in ("shlex.quote", "pipes.quote", "quote")


def _is_path_basename(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        chain = _attr_chain(node.func)
        if chain in ("os.path.basename", "posixpath.basename", "ntpath.basename", "basename"):
            return True
    if isinstance(node, ast.Attribute) and node.attr == "name":
        if isinstance(node.value, ast.Call) and _attr_chain(node.value.func) in ("Path", "pathlib.Path", "PurePath"):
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


def _is_strict_regex_pattern(pat: str) -> bool:
    if not pat or not (pat.startswith("^") or pat.startswith(r"\A")):
        return False
    if not (pat.endswith("$") or pat.endswith(r"\Z")):
        return False
    body = pat[2:] if pat.startswith(r"\A") else pat[1:]
    body = body[:-2] if body.endswith(r"\Z") else body[:-1]
    # Reject any shell metacharacters or wildcards in the pattern body
    for bad in (".*", ".+", ";", "|", "&", "`", "$", "(", ")", "<", ">", " ", r"\s"):
        if bad in body:
            return False
    return bool(_STRICT_SAFE_REGEX_RE.match(pat))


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
    ) -> None:
        self.fn = fn
        self.source = source
        self.file_path = file_path
        self.params = _extract_params(fn)
        self.param_set = set(self.params)
        self.constrained_params = set(constrained_params)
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
        # vars holding sensitive data (var -> source label) or raw tracebacks
        self.secret_vars: dict[str, str] = {}
        self.error_vars: dict[str, str] = {}
        # mitigations discovered in this function
        self.mitigations: list[Mitigation] = []
        self._collect_dataflow_and_guards()

    def _expr_taint(self, node: Optional[ast.AST], *, ignore_shell_safe: bool = False) -> Optional[str]:
        """Return originating param name if `node` depends on a tainted param."""
        if node is None:
            return None
        if ignore_shell_safe and _is_shlex_quote(node):
            return None
        if isinstance(node, ast.Name):
            if ignore_shell_safe and node.id in self.shell_safe_vars:
                return None
            return self.taint.get(node.id)
        if isinstance(node, ast.Attribute):
            # e.g. params.cmd or req.path
            base = self._expr_taint(node.value, ignore_shell_safe=ignore_shell_safe)
            if base:
                return base
            return None
        if isinstance(node, ast.Subscript):
            # e.g. arguments["cmd"]
            return self._expr_taint(node.value, ignore_shell_safe=ignore_shell_safe)
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    t = self._expr_taint(v.value, ignore_shell_safe=ignore_shell_safe)
                    if t:
                        return t
            return None
        if isinstance(node, ast.BinOp):
            return (
                self._expr_taint(node.left, ignore_shell_safe=ignore_shell_safe)
                or self._expr_taint(node.right, ignore_shell_safe=ignore_shell_safe)
            )
        if isinstance(node, ast.Call):
            if ignore_shell_safe and _is_shlex_quote(node):
                return None
            # Handle dict.get("k"), str.format(...), str.strip(), os.path.join(...), Path(...)
            if isinstance(node.func, ast.Attribute):
                base_t = self._expr_taint(node.func.value, ignore_shell_safe=ignore_shell_safe)
                if base_t:
                    return base_t
            for a in node.args:
                t = self._expr_taint(a, ignore_shell_safe=ignore_shell_safe)
                if t:
                    return t
            for kw in node.keywords:
                t = self._expr_taint(kw.value, ignore_shell_safe=ignore_shell_safe)
                if t:
                    return t
            return None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for el in node.elts:
                t = self._expr_taint(el, ignore_shell_safe=ignore_shell_safe)
                if t:
                    return t
            return None
        if isinstance(node, ast.IfExp):
            return (
                self._expr_taint(node.body, ignore_shell_safe=ignore_shell_safe)
                or self._expr_taint(node.orelse, ignore_shell_safe=ignore_shell_safe)
            )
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
        if isinstance(node, ast.Name) and node.id in self.hardcoded_host_vars:
            return True
        if isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
            prefix = _const_str(first)
            if prefix and _HARDCODED_HOST_RE.match(prefix):
                return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = _const_str(node.left)
            if left and _HARDCODED_HOST_RE.match(left):
                return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            tmpl = _const_str(node.func.value)
            if tmpl and _HARDCODED_HOST_RE.match(tmpl):
                return True
        return False

    def _is_redaction_call(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        chain = _attr_chain(node.func)
        last = chain.split(".")[-1] if chain else ""
        return bool(_REDACT_FN_RE.search(last))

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
            if isinstance(node.func, ast.Attribute):
                s = self._secret_source(node.func.value)
                if s:
                    return s
            for a in node.args:
                s = self._secret_source(a)
                if s:
                    return s
            for kw in node.keywords:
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
                        elif _is_path_basename(node.value):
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

    def _inspect_if_guard(self, node: ast.If) -> None:
        test = node.test
        # 1. Allowlist: `if param not in ALLOWED:` or `if param in ALLOWED:`
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn)):
            t = self._expr_taint(test.left)
            if t and isinstance(test.comparators[0], (ast.Set, ast.List, ast.Tuple, ast.Name)):
                # Name must look like a constant/allowlist or be a literal collection
                comp = test.comparators[0]
                if isinstance(comp, (ast.Set, ast.List, ast.Tuple)) or (
                    isinstance(comp, ast.Name)
                    and (comp.id.isupper() or any(w in comp.id.lower() for w in ("allow", "valid", "safe", "whitelist")))
                ):
                    self.mitigations.append(Mitigation(
                        kind="allowlist",
                        detail=_snippet(self.source, test),
                        param=t,
                        line=node.lineno,
                    ))

        # 2. Strict regex guard: `if not re.fullmatch(r"^[a-zA-Z0-9_-]+$", param):`
        call = test.operand if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) else test
        if isinstance(call, ast.Call):
            chain = _attr_chain(call.func)
            if chain in ("re.fullmatch", "re.match") and len(call.args) >= 2:
                pat = _const_str(call.args[0])
                t = self._expr_taint(call.args[1])
                if pat and t and _is_strict_regex_pattern(pat):
                    self.mitigations.append(Mitigation(
                        kind="regex_strict",
                        detail=f"{chain}({pat!r}, {t})",
                        param=t,
                        line=node.lineno,
                    ))
            # 3. Path confinement: `resolved.is_relative_to(base)`
            if isinstance(call.func, ast.Attribute) and call.func.attr == "is_relative_to":
                t = self._expr_taint(call.func.value)
                if t:
                    self.mitigations.append(Mitigation(
                        kind="path_confinement",
                        detail=_snippet(self.source, call),
                        param=t,
                        line=node.lineno,
                    ))
            # 4. Path confinement: `resolved.startswith(base)` / `str(resolved).startswith(base)`
            if isinstance(call.func, ast.Attribute) and call.func.attr == "startswith" and call.args:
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
                        line=node.lineno,
                    ))

        # 5. Path confinement: `os.path.commonpath([base, resolved]) == base`
        if isinstance(test, ast.Compare) and isinstance(test.left, ast.Call):
            if _attr_chain(test.left.func) in ("os.path.commonpath", "commonpath"):
                t = self._expr_taint(test.left)
                if t:
                    self.mitigations.append(Mitigation(
                        kind="path_confinement",
                        detail=_snippet(self.source, test),
                        param=t,
                        line=node.lineno,
                    ))

        # 6. Traversal check: `if ".." in p or os.path.isabs(p):`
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

        # 7. SSRF guard: parsed.hostname in ALLOWED_HOSTS or urlparse(u).hostname in ...
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn)):
            left = test.left
            if isinstance(left, ast.Attribute) and left.attr in ("hostname", "netloc", "host"):
                t = None
                if isinstance(left.value, ast.Name) and left.value.id in self.parsed_url_vars:
                    t = self.parsed_url_vars[left.value.id]
                else:
                    t = self._expr_taint(left.value)
                if t:
                    self.mitigations.append(Mitigation(
                        kind="url_host_allowlist",
                        detail=_snippet(self.source, test),
                        param=t,
                        line=node.lineno,
                    ))

        # 8. SSRF guard: ipaddress.ip_address(...).is_private / is_loopback / is_link_local
        src_test = _snippet(self.source, test, max_len=200)
        if any(tok in src_test for tok in (".is_private", ".is_loopback", ".is_link_local", ".is_reserved", "ip_address(")):
            t = self._expr_taint(test)
            self.mitigations.append(Mitigation(
                kind="private_ip_block",
                detail=src_test,
                param=t,
                line=node.lineno,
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
            if t:
                mode = _const_str(call.args[1]) if len(call.args) >= 2 else None
                for kw in call.keywords:
                    if kw.arg == "mode":
                        mode = _const_str(kw.value)
                op = "write" if _is_write_mode(mode) else "read"
                extra = []
                if _is_path_basename(path_node) or (isinstance(path_node, ast.Name) and path_node.id in self.path_safe_vars):
                    extra.append(Mitigation(kind="path_basename", detail="basename applied", param=t, line=call.lineno))
                return self._make_candidate(
                    "CWE-22", chain, "filesystem", op, Role.PATH_ARG, t, path_node, call.lineno, extra
                )

        # 2. os.* and shutil.* filesystem sinks
        if chain in _PY_FS_READ_CALLS and call.args:
            path_node = call.args[0]
            t = self._expr_taint(path_node)
            if t:
                return self._make_candidate(
                    "CWE-22", chain, "filesystem", "read", Role.PATH_ARG, t, path_node, call.lineno
                )
        if chain in _PY_FS_WRITE_CALLS and call.args:
            for arg_node in call.args[:2]:
                t = self._expr_taint(arg_node)
                if t:
                    return self._make_candidate(
                        "CWE-22", chain, "filesystem", "write", Role.PATH_ARG, t, arg_node, call.lineno
                    )

        # 3. pathlib.Path(...).read_text() / write_text() / unlink() / open() / ...
        # Require receiver to be a pathlib.Path expression/var (avoids str.replace / container.rename FPs)
        if isinstance(call.func, ast.Attribute):
            attr = call.func.attr
            recv = call.func.value
            if (attr in _PY_PATH_READ_METHODS or attr in _PY_PATH_WRITE_METHODS or attr == "open") and self._is_path_obj(recv):
                t = self._expr_taint(recv)
                if t:
                    if attr == "open":
                        mode = _const_str(call.args[0]) if call.args else None
                        for kw in call.keywords:
                            if kw.arg == "mode":
                                mode = _const_str(kw.value)
                        op = "write" if _is_write_mode(mode) else "read"
                    else:
                        op = "write" if attr in _PY_PATH_WRITE_METHODS else "read"
                    extra = []
                    if isinstance(recv, ast.Name) and recv.id in self.path_safe_vars:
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

        # 2. requests.get/post/... / httpx.get/post/... / session.get/post/...
        elif isinstance(call.func, ast.Attribute) and call.func.attr in _PY_HTTP_METHODS:
            method = call.func.attr
            parts = chain.split(".")
            root_name = parts[0].lower() if parts else ""
            is_known_http_mod = len(parts) == 2 and root_name in _PY_HTTP_MODULES
            is_http_client_var = len(parts) == 2 and root_name in _PY_HTTP_CLIENT_EXACT
            if is_known_http_mod or is_http_client_var:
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
                # (avoids dict/cache/SDK .get(id) FPs)
                if url_node is not None and is_http_client_var and not is_known_http_mod:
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
        return self._make_candidate(
            "CWE-918", sink_kind, "http", None, Role.URL_ARG, t, url_node, call.lineno
        )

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
) -> list[Candidate]:
    """Extract Q3 (CWE-78, CWE-22, CWE-918, CWE-200/209) candidates for one function."""
    return _Q3FuncAnalyzer(
        fn=fn,
        source=source,
        file_path=file_path,
        is_tool=is_tool,
        reach_chain=reach_chain,
        constrained_params=constrained_params,
    ).run()
