"""Static analyzer for Python MCP servers.

Intraprocedural taint: tool-handler parameters are sources, argv lists passed to
subprocess/os exec calls are sinks. For each tainted argv element we record its
*role* (positional vs. value of an explicit flag vs. spliced option form) and any
mitigations present in the function. detect.py decides if that is a Finding.

Standard library only — no third-party dependencies.
"""
from __future__ import annotations

import ast
import copy
import warnings
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate, ScanResult, fast_source_segment
from .python_db import scan_function_db
from .python_q3 import build_q3_project_context, collect_module_url_consts, scan_function_q3
from .python_transport import scan_module_transport
from .python_reach import (
    FUNCTIONS,
    resolve_expr_target,
    resolve_module_symbols,
    scope_nodes,
    tool_paths,
)

_SUBPROCESS_SINKS = {"run", "call", "check_call", "check_output", "Popen"}
_OS_SINKS = {"execv", "execve", "execvp", "execvpe", "spawnv", "spawnve"}
# argv is the positional *args directly, not a single list argument
_VARARGS_SINKS = {"create_subprocess_exec"}


def _attr_chain(node: ast.AST) -> str:
    """'subprocess.run' / 'os.execv' / 'mcp.tool' as a dotted string."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_sink(call: ast.Call) -> tuple[Optional[str], bool]:
    """Return (sink_kind, is_varargs). is_varargs=True means argv is call.args."""
    f = call.func
    if isinstance(f, ast.Attribute):
        chain = _attr_chain(f)
        last = f.attr
        if last in _VARARGS_SINKS:
            return f"asyncio.{last}", True
        if last in _SUBPROCESS_SINKS and ("subprocess" in chain or last == "Popen"):
            return f"subprocess.{last}", False
        if last in _OS_SINKS:
            return f"os.{last}", False
    elif isinstance(f, ast.Name):
        if f.id in _VARARGS_SINKS:
            return f"asyncio.{f.id}", True
        if f.id in _SUBPROCESS_SINKS:
            return f"subprocess.{f.id}", False
    return None, False


def _gitpython_call(call: ast.Call) -> Optional[tuple[str, list[ast.AST]]]:
    """GitPython exec site: <repo>.git.<subcommand>(args...).

    GitPython forwards positional args straight to the git binary without an
    option-stopping separator, so a tainted positional is argument injection
    (the mechanism behind several mcp-server-git CVEs).
    """
    f = call.func
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute) \
            and f.value.attr == "git":
        sub = f.attr.replace("_", "-")
        return sub, list(call.args)
    return None


def _const_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


@dataclass
class _SchemaInfo:
    """Module/project-level Enum and Pydantic BaseModel schema constraints."""
    safe_enums: set[str] = field(default_factory=set)
    # model_name -> set of field names with safe Literal/Enum/bool constraints
    model_constrained: dict[str, set[str]] = field(default_factory=dict)
    # model_name -> set of field names with non-dash regex / ge>=0 / @field_validator dash guards
    model_dash_guarded: dict[str, set[str]] = field(default_factory=dict)


def _is_safe_non_dash_regex(pattern: str) -> bool:
    """True iff `pattern` is anchored at start and its first required token cannot match '-'.

    Fail-closed: rejects unanchored patterns, wildcards (`.`), optional first tokens
    (`*`, `?`), top-level alternations (`|`), and character classes that admit `-`.
    """
    if not pattern:
        return False
    if pattern.startswith(r"\A"):
        rest = pattern[2:]
    elif pattern.startswith("^"):
        rest = pattern[1:]
    else:
        return False
    if not rest:
        return False
    # Reject top-level alternation outside character classes (fail-closed)
    in_class = False
    i = 0
    while i < len(rest):
        ch = rest[i]
        if ch == "\\" and i + 1 < len(rest):
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif ch == "|" and not in_class:
            return False
        i += 1

    # Strip leading non-capturing/capturing group openers
    while rest.startswith("(?:") or (rest.startswith("(") and not rest.startswith("(?")):
        rest = rest[3:] if rest.startswith("(?:") else rest[1:]
    if not rest:
        return False

    def _next_is_optional(after: str) -> bool:
        if not after:
            return False
        if after[0] in ("*", "?"):
            return True
        if after.startswith("{0"):
            return True
        return False

    # Case 1: character class [...]
    if rest[0] == "[":
        negated = len(rest) > 1 and rest[1] == "^"
        start = 2 if negated else 1
        end = start
        while end < len(rest):
            if rest[end] == "\\" and end + 1 < len(rest):
                end += 2
                continue
            if rest[end] == "]" and end > start:
                break
            end += 1
        if end >= len(rest) or rest[end] != "]":
            return False
        body = rest[start:end]
        after = rest[end + 1:]
        if _next_is_optional(after):
            return False
        if negated:
            # Safe if '-' is explicitly excluded from the negated class
            return "-" in body
        # Positive class: reject literal '-' at start/end or escaped '\-'
        if body.startswith("-") or body.endswith("-") or r"\-" in body:
            return False
        # Also ensure no range spans ASCII 45 ('-'), e.g. '!-/'
        j = 0
        while j < len(body):
            if body[j] == "\\" and j + 1 < len(body):
                j += 2
                continue
            if j + 2 < len(body) and body[j + 1] == "-":
                if ord(body[j]) <= ord("-") <= ord(body[j + 2]):
                    return False
                j += 3
                continue
            j += 1
        return bool(body)

    # Case 2: shorthand escape \w or \d (neither matches '-')
    if rest.startswith((r"\w", r"\d")):
        return not _next_is_optional(rest[2:])

    # Case 3: literal safe leading character (not '-', not '.', not '\\', not metachar)
    if rest[0] not in "-.\\^$*+?{}[]()|":
        return not _next_is_optional(rest[1:])

    return False


def _unwrap_optional_ann(ann: ast.AST) -> tuple[ast.AST, list[ast.AST]]:
    """Unwrap Optional[T], T | None, and Annotated[T, meta...].
    Returns (core_type, metadata_nodes)."""
    meta: list[ast.AST] = []
    cur = ann
    for _ in range(4):
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr):
            left, right = cur.left, cur.right
            if isinstance(right, ast.Constant) and right.value is None:
                cur = left
                continue
            if isinstance(left, ast.Constant) and left.value is None:
                cur = right
                continue
        if isinstance(cur, ast.Subscript):
            base = cur.value
            name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "")
            if name == "Optional":
                cur = cur.slice
                continue
            if name == "Annotated" and isinstance(cur.slice, ast.Tuple) and cur.slice.elts:
                meta.extend(cur.slice.elts[1:])
                cur = cur.slice.elts[0]
                continue
        break
    return cur, meta


def _field_call_constraints(call: ast.AST) -> tuple[bool, bool]:
    """Inspect a Pydantic `Field(...)` call. Returns (is_dash_safe_regex, is_nonneg_num)."""
    if not isinstance(call, ast.Call):
        return False, False
    fn = call.func
    name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
    if name != "Field":
        return False, False
    dash_safe = False
    nonneg = False
    for kw in call.keywords:
        if kw.arg in ("pattern", "regex"):
            pat = _const_str(kw.value)
            if pat and _is_safe_non_dash_regex(pat):
                dash_safe = True
        elif kw.arg == "ge" and isinstance(kw.value, ast.Constant) \
                and isinstance(kw.value.value, (int, float)) and kw.value.value >= 0:
            nonneg = True
        elif kw.arg == "gt" and isinstance(kw.value, ast.Constant) \
                and isinstance(kw.value.value, (int, float)) and kw.value.value >= -1:
            nonneg = True
    return dash_safe, nonneg


def _ann_is_constrained(ann: Optional[ast.AST], safe_enums: set[str]) -> bool:
    """True if annotation guarantees a safe closed set of non-dash values (Literal, Enum, bool)."""
    if ann is None:
        return False
    core, _ = _unwrap_optional_ann(ann)
    if isinstance(core, ast.Name):
        return core.id == "bool" or core.id in safe_enums
    if isinstance(core, ast.Attribute):
        return core.attr in safe_enums
    if isinstance(core, ast.Subscript):
        base = core.value
        name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "")
        if name == "Literal":
            elts = core.slice.elts if isinstance(core.slice, ast.Tuple) else [core.slice]
            if not elts:
                return False
            for e in elts:
                if not isinstance(e, ast.Constant):
                    return False
                if isinstance(e.value, str) and e.value.startswith("-"):
                    return False
            return True
    return False


def _ann_is_dash_guarded(ann: Optional[ast.AST], default: Optional[ast.AST]) -> bool:
    """True if Annotated[..., Field(pattern=...)] or `= Field(pattern=...)` (or int with ge>=0)
    prevents leading '-'."""
    calls: list[ast.AST] = []
    is_numeric = False
    if ann is not None:
        core, meta = _unwrap_optional_ann(ann)
        calls.extend(meta)
        if isinstance(core, ast.Name) and core.id in ("int", "float"):
            is_numeric = True
    if default is not None:
        calls.append(default)
    for c in calls:
        dash_safe, nonneg = _field_call_constraints(c)
        if dash_safe or (is_numeric and nonneg):
            return True
    return False


@dataclass
class _FuncSummary:
    """Interprocedural summary for a top-level Python function."""
    params: list[str]
    dash_params: set[int] = field(default_factory=set)
    allow_params: set[int] = field(default_factory=set)
    return_deps: Optional[set[int]] = None
    argv_template: Optional[list[ast.AST]] = None


def _call_arg_for_param(call: ast.Call, params: list[str], idx: int) -> Optional[ast.AST]:
    """Return the AST argument passed to parameter `idx` (positional or keyword)."""
    if idx < len(call.args):
        return call.args[idx]
    if idx < len(params):
        pname = params[idx]
        for kw in call.keywords:
            if kw.arg == pname:
                return kw.value
    return None


class _ParamSubstituter(ast.NodeTransformer):
    def __init__(self, mapping: dict[str, ast.AST]):
        self.mapping = mapping

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if node.id in self.mapping:
            return copy.deepcopy(self.mapping[node.id])
        return node


def _instantiate_argv_template(template: list[ast.AST], params: list[str], call: ast.Call) -> Optional[list[ast.AST]]:
    """Substitute call arguments into a helper's argv_template."""
    mapping: dict[str, ast.AST] = {}
    for i, pname in enumerate(params):
        arg = _call_arg_for_param(call, params, i)
        if arg is not None:
            mapping[pname] = arg
    sub = _ParamSubstituter(mapping)
    out: list[ast.AST] = []
    for elem in template:
        cloned = copy.deepcopy(elem)
        res = sub.visit(cloned)
        res._synthetic = True
        out.append(res)
    return out


def _static_list_elts(node: ast.AST) -> Optional[list[ast.AST]]:
    """Extract element nodes from a list/tuple literal or optional ternary list."""
    if isinstance(node, (ast.List, ast.Tuple)):
        return list(node.elts)
    if isinstance(node, ast.IfExp) \
            and isinstance(node.body, (ast.List, ast.Tuple)) \
            and isinstance(node.orelse, (ast.List, ast.Tuple)):
        if not node.orelse.elts:
            return list(node.body.elts)
        if not node.body.elts:
            return list(node.orelse.elts)
    return None


class _FuncAnalyzer:
    def __init__(
        self,
        func: ast.AST,
        source: str,
        path: str,
        module_tree: Optional[ast.AST] = None,
        *,
        file_path: Optional[Path] = None,
        exports: Optional[dict] = None,
        mod_imports: Optional[dict] = None,
        summaries: Optional[dict] = None,
        schemas: Optional[_SchemaInfo] = None,
        require_raise_for_guards: bool = False,
    ):
        self.func = func
        self.source = source
        self.path = path
        self.module_tree = module_tree
        self.file_path = file_path or Path(path)
        self.exports = exports or {}
        self.mod_imports = mod_imports or {}
        self.summaries = summaries or {}
        self.schemas = schemas or _SchemaInfo()
        self.require_raise_for_guards = require_raise_for_guards
        self.params = self._param_names(func)
        self.param_models: dict[str, str] = self._param_model_types(func)
        self.tainted: set[str] = set(self.params)
        self.param_of: dict[str, str] = {p: p for p in self.params}
        self.list_elems: dict[str, list[ast.AST]] = {}
        self.mitigations: list[Mitigation] = []
        self.constrained: set[str] = set()
        # names that reach the sink UNCHANGED: the params themselves and pure
        # aliases (`y = x`). A guard on a derived value (`y = f(x)`) is not credited,
        # except pure dash-preserving normalizations (`y = x.lower().strip()`).
        self.pure_alias: set[str] = set(self.params)
        self.normalized_alias: set[str] = set()

    def _param_model_types(self, func) -> dict[str, str]:
        """Map param name -> Pydantic BaseModel class name when annotated."""
        known = set(self.schemas.model_constrained) | set(self.schemas.model_dash_guarded)
        if not known:
            return {}
        out: dict[str, str] = {}
        a = func.args
        for grp in (a.posonlyargs, a.args, a.kwonlyargs):
            for arg in grp:
                if arg.annotation is None:
                    continue
                core, _ = _unwrap_optional_ann(arg.annotation)
                name = core.attr if isinstance(core, ast.Attribute) else getattr(core, "id", "")
                if name in known:
                    out[arg.arg] = name
        return out

    def _resolve_summary(self, func_node: ast.AST) -> Optional[tuple[str, _FuncSummary]]:
        if not self.summaries:
            return None
        target = resolve_expr_target(func_node, self.file_path, self.exports, self.mod_imports)
        if target is None:
            return None
        summary = self.summaries.get(target)
        if summary is None:
            return None
        return target[1].name, summary

    @staticmethod
    def _param_names(func) -> list[str]:
        a = func.args
        names = []
        for grp in (a.posonlyargs, a.args, a.kwonlyargs):
            for arg in grp:
                if arg.arg not in ("self", "cls"):
                    names.append(arg.arg)
        return names

    # ---- taint propagation -------------------------------------------------
    def _expr_taint_source(self, node: ast.AST) -> Optional[str]:
        """Return the originating param name if expr's VALUE depends on a tainted name.

        Conditional expressions (`A if cond else B`) only propagate taint from
        their value branches (`A`, `B`), never from the boolean condition `cond`:
        `flags = ["--ff-only"] if ff_only else []` produces only literal tokens.
        """
        if isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.Name):
            if node.id in self.tainted:
                return self.param_of.get(node.id, node.id)
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.value.id in self.param_models:
            return f"{node.value.id}.{node.attr}"
        if isinstance(node, ast.IfExp):
            return self._expr_taint_source(node.body) or self._expr_taint_source(node.orelse)
        if isinstance(node, ast.Call):
            resolved = self._resolve_summary(node.func)
            if resolved is not None:
                _, summary = resolved
                if summary.return_deps is not None:
                    for idx in summary.return_deps:
                        arg = _call_arg_for_param(node, summary.params, idx)
                        if arg is not None:
                            src = self._expr_taint_source(arg)
                            if src is not None:
                                return src
                    return None
        for child in ast.iter_child_nodes(node):
            src = self._expr_taint_source(child)
            if src is not None:
                return src
        return None

    def _collect_lists(self):
        """Track argv lists built via literal, then .append/.extend/`+= [...]`.

        Operations are applied in source order (lineno, col) so element ordering
        — which drives positional-vs-option-value roles — is preserved.
        """
        seeds: dict[str, list[ast.AST]] = {}
        ops: list[tuple[tuple[int, int], str, str, list[ast.AST]]] = []

        for node in ast.walk(self.func):
            if isinstance(node, ast.Assign):
                elts = self._list_seed_elts(node.value)
                if elts is not None:
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            seeds[tgt.id] = elts
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) \
                    and isinstance(node.op, ast.Add) and isinstance(node.value, (ast.List, ast.Tuple)):
                ops.append(((node.lineno, node.col_offset), "extend",
                            node.target.id, list(node.value.elts)))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name):
                name = node.func.value.id
                if node.func.attr == "append" and node.args:
                    ops.append(((node.lineno, node.col_offset), "append", name, [node.args[0]]))
                elif node.func.attr == "extend" and node.args:
                    ext_elts = self._list_seed_elts(node.args[0])
                    if ext_elts is not None:
                        ops.append(((node.lineno, node.col_offset), "extend", name, ext_elts))

        self.list_elems = {k: list(v) for k, v in seeds.items()}
        for _, _, name, elts in sorted(ops, key=lambda o: o[0]):
            if name in self.list_elems:
                self.list_elems[name].extend(elts)

    def _list_seed_elts(self, node: ast.AST) -> Optional[list[ast.AST]]:
        """Extract element nodes from a list/tuple literal, optional ternary list,
        or a call to a summarized argv-template helper."""
        elts = _static_list_elts(node)
        if elts is not None:
            return self._expand_starred(elts)
        if isinstance(node, ast.Call):
            resolved = self._resolve_summary(node.func)
            if resolved is not None:
                _, summary = resolved
                if summary.argv_template is not None:
                    inst = _instantiate_argv_template(summary.argv_template, summary.params, node)
                    return self._expand_starred(inst) if inst is not None else None
        return None

    def _propagate(self):
        # naive fixpoint over assignments; enough for simple alias chains
        changed = True
        while changed:
            changed = False
            for node in ast.walk(self.func):
                if isinstance(node, ast.Assign):
                    src = self._expr_taint_source(node.value)
                    if src:
                        for tgt in node.targets:
                            if isinstance(tgt, ast.Name) and tgt.id not in self.tainted:
                                self.tainted.add(tgt.id)
                                self.param_of[tgt.id] = src
                                changed = True

    def _compute_pure_aliases(self):
        """A name reaches the sink UNCHANGED iff it is a param, or it is assigned
        exactly once from a pure Name (transitively) and never mutated/rebound.
        Anything assigned more than once, via AugAssign, or from a non-Name RHS is
        impure — a guard on it is not credited to the value reaching the sink."""
        rhss: dict[str, list] = {}
        impure: set[str] = set()   # bound by a non-plain-Assign form => not provably unchanged

        def _names(tgt) -> list[str]:
            return [n.id for n in ast.walk(tgt) if isinstance(n, ast.Name)]

        for node in ast.walk(self.func):
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        rhss.setdefault(tgt.id, []).append(node.value)
                    else:  # tuple/list/starred/subscript/attribute unpacking
                        impure.update(_names(tgt))
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                rhss.setdefault(node.target.id, []).append(None)  # mutation => impure
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                impure.update(_names(node.target))
            elif isinstance(node, ast.comprehension):
                impure.update(_names(node.target))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars:
                        impure.update(_names(item.optional_vars))
            elif isinstance(node, ast.ExceptHandler) and node.name:
                impure.add(node.name)
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                impure.add(node.target.id)
            elif isinstance(node, ast.AnnAssign) and node.value is not None \
                    and isinstance(node.target, ast.Name):
                impure.add(node.target.id)

        self.pure_alias -= impure   # a param rebound by any such form is impure too
        changed = True
        while changed:
            changed = False
            for name, vals in rhss.items():
                if name in self.pure_alias or name in impure:
                    continue
                if len(vals) == 1 and isinstance(vals[0], ast.Name) \
                        and vals[0].id in self.pure_alias:
                    self.pure_alias.add(name)
                    changed = True

        # Also track single-assignment, dash-preserving string normalizations
        # like `x_norm = x.lower().strip()` (whitespace-only strip / case fold).
        _NORM_METHODS = {"lower", "upper", "casefold", "strip", "lstrip", "rstrip"}

        def _is_norm_of(expr: ast.AST, allowed_bases: set[str]) -> bool:
            cur = expr
            saw_norm = False
            while isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute) \
                    and cur.func.attr in _NORM_METHODS and not cur.args and not cur.keywords:
                saw_norm = True
                cur = cur.func.value
            return saw_norm and isinstance(cur, ast.Name) and cur.id in allowed_bases

        changed = True
        while changed:
            changed = False
            known_bases = self.pure_alias | self.normalized_alias
            for name, vals in rhss.items():
                if name in known_bases or name in impure:
                    continue
                if len(vals) == 1 and vals[0] is not None and _is_norm_of(vals[0], known_bases):
                    self.normalized_alias.add(name)
                    changed = True

    # ---- mitigations -------------------------------------------------------
    def _collect_mitigations(self):
        # schema-level Literal/Enum/bool/Field annotations on params
        a = self.func.args
        pos_args = list(a.posonlyargs) + list(a.args)
        pos_defaults: list[Optional[ast.AST]] = [None] * (len(pos_args) - len(a.defaults)) + list(a.defaults)
        kw_defaults: list[Optional[ast.AST]] = list(a.kw_defaults)
        param_pairs = list(zip(pos_args, pos_defaults)) + list(zip(a.kwonlyargs, kw_defaults))
        for arg, default in param_pairs:
            if arg.arg in ("self", "cls"):
                continue
            ann = arg.annotation
            if _ann_is_constrained(ann, self.schemas.safe_enums):
                self.constrained.add(arg.arg)
            elif _ann_is_dash_guarded(ann, default):
                self.mitigations.append(Mitigation(
                    "dash_check", f"Pydantic Field constraint on {arg.arg}",
                    param=arg.arg, line=0,
                ))
            # Pydantic BaseModel parameter: propagate per-field constraints & validators
            if arg.arg in self.param_models:
                mname = self.param_models[arg.arg]
                for fld in self.schemas.model_constrained.get(mname, ()):
                    self.constrained.add(f"{arg.arg}.{fld}")
                for fld in self.schemas.model_dash_guarded.get(mname, ()):
                    self.mitigations.append(Mitigation(
                        "dash_check", f"Pydantic {mname}.{fld} schema/validator constraint",
                        param=f"{arg.arg}.{fld}", line=0,
                    ))

        # A guard counts only when its test GOVERNS A REJECT (an `if` whose body
        # raises) and the polarity is right. Without this, `if x.startswith('-'):
        # log(x)` (no reject) was credited, and `if x in BLOCKED: raise` (a
        # denylist) was miscredited as an allowlist that cleared the finding.
        #
        # The guard must also DOMINATE the sink. We approximate that cheaply: only
        # TOP-LEVEL `if` statements of the function body are considered (a guard
        # nested in an outer if/for/while/try/with, or inside a nested def/lambda,
        # does not unconditionally run), and run() keeps a guard for a sink only
        # when the guard lexically precedes it. Under-claims (a guard under
        # `if x is not None:` is dropped) — the safe direction.
        reject_nodes = (ast.Raise,) if self.require_raise_for_guards else (ast.Raise, ast.Return)
        for node in self.func.body:
            if isinstance(node, ast.If):
                # the reject must be UNCONDITIONAL: a `raise` (or early `return`
                # for direct handlers) among the top-level statements of this
                # if's body.
                if not any(isinstance(s, reject_nodes) for s in node.body):
                    continue
                # record the guard's END line: a sink nested inside the guard body
                # (even one that also raises) must NOT be treated as protected by it.
                for pred in self._independent_rejectors(node.test):
                    self._credit_guard(pred, node.end_lineno or node.lineno)
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                self._credit_interprocedural_guard(node.value, node.end_lineno or node.lineno)

    def _credit_interprocedural_guard(self, call: ast.Call, line: int) -> None:
        resolved = self._resolve_summary(call.func)
        if resolved is None:
            return
        callee_name, summary = resolved
        for idx in summary.dash_params:
            arg = _call_arg_for_param(call, summary.params, idx)
            if isinstance(arg, ast.Name) and arg.id in self.pure_alias:
                self.mitigations.append(Mitigation(
                    "dash_check",
                    f"interprocedural guard {callee_name}({arg.id})",
                    param=self.param_of.get(arg.id, arg.id),
                    line=line,
                ))
        for idx in summary.allow_params:
            arg = _call_arg_for_param(call, summary.params, idx)
            if isinstance(arg, ast.Name) and arg.id in self.pure_alias:
                self.mitigations.append(Mitigation(
                    "allowlist",
                    f"interprocedural allowlist {callee_name}({arg.id})",
                    param=self.param_of.get(arg.id, arg.id),
                    line=line,
                ))

    @staticmethod
    def _is_self_truthy_guard(node: ast.AST, var_name: str) -> bool:
        """True if `node` only guards that `var_name` is a non-empty string
        (`x`, `x is not None`, or `isinstance(x, str)`). When conjoined with
        `x.startswith('-')`, any value failing this check cannot start with '-'."""
        if isinstance(node, ast.Name) and node.id == var_name:
            return True
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) \
                and node.left.id == var_name and len(node.ops) == 1 \
                and isinstance(node.ops[0], ast.IsNot) \
                and isinstance(node.comparators[0], ast.Constant) \
                and node.comparators[0].value is None:
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "isinstance" and len(node.args) == 2 \
                and isinstance(node.args[0], ast.Name) and node.args[0].id == var_name \
                and isinstance(node.args[1], ast.Name) and node.args[1].id == "str":
            return True
        return False

    def _independent_rejectors(self, test: ast.AST) -> list[ast.AST]:
        """Predicates that, on their own, make an `if <test>: raise/return` fire.

        `a or b` -> [a, b] (either disjunct alone triggers the reject). `a and b`
        triggers only when BOTH hold, so NEITHER governs the reject on its own —
        EXCEPT the idiomatic `x and x.startswith('-')` (or `x is not None and ...`),
        where falsy/None `x` can never start with '-'."""
        if isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.Or):
                out: list[ast.AST] = []
                for v in test.values:
                    out.extend(self._independent_rejectors(v))
                return out
            # And: allow only `<self-guard on x> and x.startswith('-')`
            dash_preds = [
                v for v in test.values
                if isinstance(v, ast.Call)
                and isinstance(v.func, ast.Attribute) and v.func.attr == "startswith"
                and v.args and _const_str(v.args[0]) == "-"
                and isinstance(v.func.value, ast.Name)
            ]
            if len(dash_preds) == 1:
                dp = dash_preds[0]
                var_name = dp.func.value.id
                others = [v for v in test.values if v is not dp]
                if others and all(self._is_self_truthy_guard(o, var_name) for o in others):
                    return [dp]
            return []  # And: no single predicate governs the reject
        return [test]

    def _credit_guard(self, pred: ast.AST, line: int) -> None:
        """Credit a dash_check / allowlist iff `pred` (true => reject) has the
        right polarity. A negated predicate flips it. `line` is the guard's source
        line, kept so run() can require the guard to precede the sink."""
        negated = False
        if isinstance(pred, ast.UnaryOp) and isinstance(pred.op, ast.Not):
            pred, negated = pred.operand, True

        guardable = self.pure_alias | self.normalized_alias

        # dash check: `if x.startswith('-'): raise` (a negated form would reject
        # NON-dash tokens — the opposite guard — so it is not credited). The
        # receiver must be the UNCHANGED or dash-preserving normalized value.
        if not negated and isinstance(pred, ast.Call) \
                and isinstance(pred.func, ast.Attribute) and pred.func.attr == "startswith" \
                and pred.args and _const_str(pred.args[0]) == "-" \
                and isinstance(pred.func.value, ast.Name) and pred.func.value.id in guardable:
            recv = pred.func.value
            self.mitigations.append(Mitigation(
                "dash_check", f"{recv.id}.startswith('-') guard governing a raise",
                param=self.param_of.get(recv.id, recv.id), line=line))
            return

        # allowlist: `if x not in ALLOWED: raise` rejects non-members.
        if isinstance(pred, ast.Compare) and isinstance(pred.left, ast.Name) \
                and pred.left.id in guardable and len(pred.ops) == 1:
            op = pred.ops[0]
            rejects_nonmembers = (isinstance(op, ast.NotIn) and not negated) or \
                                 (isinstance(op, ast.In) and negated)
            if rejects_nonmembers and self._is_safe_allow_container(pred.comparators[0]):
                self.mitigations.append(Mitigation(
                    "allowlist", f"membership guard rejecting non-members of {pred.left.id}",
                    param=self.param_of.get(pred.left.id, pred.left.id), line=line))
                return

        # regex guard: `if not re.match(r"^[a-zA-Z0-9]+$", x): raise` or `re.fullmatch(...)`
        # or `if not PATTERN.match(x): raise` where PATTERN = re.compile(r"^[a-zA-Z0-9]+$").
        if negated and isinstance(pred, ast.Call) and isinstance(pred.func, ast.Attribute) \
                and pred.func.attr in ("match", "fullmatch"):
            pat_str: Optional[str] = None
            target_arg: Optional[ast.AST] = None
            if isinstance(pred.func.value, ast.Name) and pred.func.value.id == "re" and len(pred.args) >= 2:
                pat_str = _const_str(pred.args[0])
                target_arg = pred.args[1]
            elif isinstance(pred.func.value, ast.Name) and len(pred.args) >= 1:
                pat_str = self._resolve_compiled_regex(pred.func.value.id)
                target_arg = pred.args[0]
            if pat_str and _is_safe_non_dash_regex(pat_str) \
                    and isinstance(target_arg, ast.Name) and target_arg.id in guardable:
                self.mitigations.append(Mitigation(
                    "dash_check", f"regex guard ({pred.func.attr}) governing a raise",
                    param=self.param_of.get(target_arg.id, target_arg.id), line=line))

    def _resolve_compiled_regex(self, name: str) -> Optional[str]:
        """Resolve `NAME = re.compile(r"...")` at local or module scope."""
        scopes = [self.func]
        if self.module_tree is not None:
            scopes.append(self.module_tree)
        for sc in scopes:
            nodes = getattr(sc, "body", []) if sc is self.module_tree else list(ast.walk(sc))
            assigns = [n for n in nodes if isinstance(n, ast.Assign)
                       and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
            if len(assigns) == 1:
                val = assigns[0].value
                if isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute) \
                        and val.func.attr == "compile" and val.args:
                    return _const_str(val.args[0])
        return None

    def _is_safe_allow_container(self, node: ast.AST) -> bool:
        """A constant list/tuple/set of string literals, none starting with '-'.

        A str container (substring test), a tainted/unresolvable expression, or any
        container holding a dash-flag is NOT a provable allowlist, so we don't clear."""
        if isinstance(node, ast.Name):  # resolve a local or module-level `ALLOWED = (...)` safely
            nm = node.id
            scope = self.func
            assigns = [n for n in ast.walk(scope) if isinstance(n, ast.Assign)
                       and any(isinstance(t, ast.Name) and t.id == nm for t in n.targets)]
            if not assigns and self.module_tree is not None:
                scope = self.module_tree
                assigns = [n for n in getattr(self.module_tree, "body", []) if isinstance(n, ast.Assign)
                           and any(isinstance(t, ast.Name) and t.id == nm for t in n.targets)]
            augmented = any(isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)
                            and n.target.id == nm for n in ast.walk(scope))
            mutated = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                          and isinstance(n.func.value, ast.Name) and n.func.value.id == nm
                          and n.func.attr in {"append", "extend", "add", "insert", "update", "__setitem__"}
                          for n in ast.walk(scope))
            # only a name bound exactly once and never mutated is a provable constant
            if len(assigns) != 1 or augmented or mutated:
                return False
            node = assigns[0].value
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id in {"frozenset", "set", "tuple"} and len(node.args) == 1:
            node = node.args[0]
        if not isinstance(node, (ast.List, ast.Tuple, ast.Set)) or not node.elts:
            return False
        vals = [_const_str(e) for e in node.elts]
        return all(v is not None and not v.startswith("-") for v in vals)

    @staticmethod
    def _is_enum_annotation(ann: ast.AST) -> bool:
        # typing.Literal[...] or Literal[...]
        if isinstance(ann, ast.Subscript):
            base = ann.value
            name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "")
            return name == "Literal"
        return False

    def _expand_starred(self, elts: list[ast.AST]) -> list[ast.AST]:
        out: list[ast.AST] = []
        for a in elts:
            if isinstance(a, ast.Starred):
                if isinstance(a.value, ast.Name) and a.value.id in self.list_elems:
                    out.extend(self.list_elems[a.value.id])
                    continue
                if isinstance(a.value, ast.Call):
                    templated = self._list_seed_elts(a.value)
                    if templated is not None:
                        out.extend(templated)
                        continue
            out.append(a)
        return out

    # ---- sinks -------------------------------------------------------------
    def _resolve_argv(self, call: ast.Call, is_varargs: bool) -> Optional[list[ast.AST]]:
        if is_varargs:
            # create_subprocess_exec(program, *args, **kw) -> argv is the positionals,
            # expanding *name when name is a tracked argv list
            return self._expand_starred(list(call.args)) or None
        if not call.args:
            return None
        first = call.args[0]
        if isinstance(first, (ast.List, ast.Tuple)):
            return self._expand_starred(list(first.elts))
        if isinstance(first, ast.Name) and first.id in self.list_elems:
            return self._expand_starred(list(self.list_elems[first.id]))
        return None

    def _build_argv(self, elts: list[ast.AST]) -> tuple[list[ArgvElem], Optional[str], bool]:
        out: list[ArgvElem] = []
        prev_literal_flag: Optional[str] = None
        binary = None
        binary_dynamic = False
        for i, el in enumerate(elts):
            lit = _const_str(el)
            tainted_src = None if lit is not None else self._expr_taint_source(el)
            role = Role.UNKNOWN
            if i == 0:
                binary = lit
                binary_dynamic = lit is None
            if tainted_src is not None:
                role = self._role_for(el, prev_literal_flag)
            src_text = ast.unparse(el) if getattr(el, "_synthetic", False) else (
                fast_source_segment(self.source, el) or ""
            )
            out.append(ArgvElem(
                index=i,
                is_literal=lit is not None,
                literal_value=lit,
                tainted=tainted_src is not None,
                source_param=tainted_src,
                role=role,
                src=src_text,
            ))
            prev_literal_flag = lit if (lit is not None and lit.startswith("-")) else None
        return out, binary, binary_dynamic

    def _role_for(self, el: ast.AST, prev_literal_flag: Optional[str]) -> Role:
        # f"--opt={x}" or "--opt=" + x  -> option form;
        # a non-empty literal prefix that does NOT start with '-' (e.g. f"fps={fps}")
        # cannot be parsed as a CLI option unless it is the value of a preceding flag.
        if isinstance(el, ast.JoinedStr):
            first = el.values[0] if el.values else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value:
                if first.value.startswith("-"):
                    return Role.OPTION_FORM
                if prev_literal_flag is None:
                    return Role.UNKNOWN
        if isinstance(el, ast.BinOp) and isinstance(el.op, ast.Add):
            left = _const_str(el.left)
            if left:
                if left.startswith("-"):
                    return Role.OPTION_FORM
                if prev_literal_flag is None:
                    return Role.UNKNOWN
        if prev_literal_flag is not None:
            return Role.OPTION_VALUE
        return Role.POSITIONAL

    @staticmethod
    def _subcommand(elts: list[ArgvElem]) -> tuple[Optional[str], Optional[int]]:
        # first literal token after the binary that isn't an option
        for el in elts[1:]:
            if el.is_literal and el.literal_value and not el.literal_value.startswith("-"):
                return el.literal_value, el.index
        return None, None

    def run(self, is_mcp_tool: bool, reach_chain: tuple[str, ...] = ()) -> list[Candidate]:
        self._collect_lists()
        self._propagate()
        self._compute_pure_aliases()
        self._collect_mitigations()
        tool = Tool(
            name=self.func.name,
            params=self.params,
            is_mcp_tool=is_mcp_tool,
            file=self.path,
            line=self.func.lineno,
        )
        scoped_calls = set()
        reached_tool = tool
        if len(reach_chain) > 1 and not is_mcp_tool:
            scoped_calls = {node for node in scope_nodes(self.func.body) if isinstance(node, ast.Call)}
            reached_tool = replace(tool, tool_reachable=True, reach_grade="call_only",
                                   reach_chain=list(reach_chain))
        cands: list[Candidate] = []
        for node in ast.walk(self.func):
            if not isinstance(node, ast.Call):
                continue

            gp = _gitpython_call(node)
            if gp:
                sub, arg_nodes = gp
                kind = f"gitpython:repo.git.{sub.replace('-', '_')}"
                synth = [ast.Constant(value="git"), ast.Constant(value=sub)] + self._expand_starred(arg_nodes)
                elts = synth
                is_varargs = False
            else:
                kind, is_varargs = _is_sink(node)
                if not kind:
                    continue
                elts = self._resolve_argv(node, is_varargs)
                if not elts:
                    continue
            argv, binary, binary_dynamic = self._build_argv(elts)
            site = ExecSite(
                kind=kind, binary=binary, binary_dynamic=binary_dynamic,
                argv=argv, file=self.path, line=node.lineno,
            )
            sub, sub_idx = self._subcommand(argv)
            # a guard mitigates a sink only when its WHOLE statement precedes the
            # sink line (so a sink nested inside the guard body is not credited);
            # a mitigation with no recorded line is not applied here (fail closed).
            sink_line = node.lineno
            applicable = [m for m in self.mitigations
                          if m.line is not None and m.line < sink_line]
            cands.append(Candidate(
                tool=reached_tool if node in scoped_calls else tool,
                site=site, subcommand=sub, subcommand_index=sub_idx,
                mitigations=applicable,
                constrained_params=set(self.constrained),
            ))
        return cands


def _is_tool_decorator(func: ast.AST) -> bool:
    for dec in getattr(func, "decorator_list", []):
        target = dec.func if isinstance(dec, ast.Call) else dec
        chain = _attr_chain(target).lower()
        if "tool" in chain:
            return True
    return False


def _compute_return_deps(fn: ast.AST, params: list[str]) -> Optional[set[int]]:
    """Return the subset of parameter indices that can flow into `fn`'s return value,
    or None if uncertain (fail-closed)."""
    if fn.args.vararg is not None or fn.args.kwarg is not None:
        return None
    returns = [n for n in scope_nodes(fn.body) if isinstance(n, ast.Return) and n.value is not None]
    if not returns:
        return None

    deps: dict[str, set[int]] = {p: {i} for i, p in enumerate(params)}

    def expr_deps(node: ast.AST) -> set[int]:
        if isinstance(node, ast.Constant):
            return set()
        if isinstance(node, ast.Name):
            return set(deps.get(node.id, ()))
        if isinstance(node, ast.IfExp):
            return expr_deps(node.body) | expr_deps(node.orelse)
        out: set[int] = set()
        for child in ast.iter_child_nodes(node):
            out |= expr_deps(child)
        return out

    changed = True
    while changed:
        changed = False
        for node in scope_nodes(fn.body):
            if isinstance(node, ast.Assign):
                d = expr_deps(node.value)
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        prev = deps.get(tgt.id, set())
                        if not d.issubset(prev):
                            deps[tgt.id] = prev | d
                            changed = True
                    elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                        prev = deps.get(tgt.value.id, set())
                        if not d.issubset(prev):
                            deps[tgt.value.id] = prev | d
                            changed = True
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                d = expr_deps(node.value)
                prev = deps.get(node.target.id, set())
                if not d.issubset(prev):
                    deps[node.target.id] = prev | d
                    changed = True
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.attr in {"append", "extend", "insert", "add", "update", "setdefault"}:
                d: set[int] = set()
                for a in node.args:
                    d |= expr_deps(a)
                for kw in node.keywords:
                    d |= expr_deps(kw.value)
                prev = deps.get(node.func.value.id, set())
                if not d.issubset(prev):
                    deps[node.func.value.id] = prev | d
                    changed = True

    ret_deps: set[int] = set()
    for r in returns:
        ret_deps |= expr_deps(r.value)
    return ret_deps


def _compute_argv_template(fn: ast.AST) -> Optional[list[ast.AST]]:
    """If every non-empty return in `fn` returns a single consistent list/tuple
    (or optional ternary list), return its element ASTs as an argv template."""
    returns = [n for n in scope_nodes(fn.body) if isinstance(n, ast.Return)]
    if not returns:
        return None
    non_empty: list[list[ast.AST]] = []
    for r in returns:
        if r.value is None:
            return None
        elts = _static_list_elts(r.value)
        if elts is None:
            return None
        if elts:
            non_empty.append(elts)
    if len(non_empty) == 1:
        return non_empty[0]
    return None


def _build_summaries(modules: dict, root: Path):
    """Build interprocedural summaries for all top-level Python functions."""
    definitions, exports, mod_imports = resolve_module_symbols(modules, root)
    summaries: dict[tuple[Path, ast.AST], _FuncSummary] = {}
    pure_aliases: dict[tuple[Path, ast.AST], tuple[set[str], dict[str, int]]] = {}

    for path, (source, tree) in modules.items():
        for name, fn in definitions[path].items():
            analyzer = _FuncAnalyzer(
                fn, source, str(path), module_tree=tree,
                file_path=path, exports=exports, mod_imports=mod_imports,
                require_raise_for_guards=True,
            )
            analyzer._compute_pure_aliases()
            analyzer._collect_mitigations()
            param_idx = {p: i for i, p in enumerate(analyzer.params)}
            dash_params = {
                param_idx[m.param] for m in analyzer.mitigations
                if m.kind == "dash_check" and m.param in param_idx
            }
            allow_params = {
                param_idx[m.param] for m in analyzer.mitigations
                if m.kind == "allowlist" and m.param in param_idx
            }
            summaries[(path, fn)] = _FuncSummary(
                params=analyzer.params,
                dash_params=dash_params,
                allow_params=allow_params,
                return_deps=_compute_return_deps(fn, analyzer.params),
                argv_template=_compute_argv_template(fn),
            )
            pure_aliases[(path, fn)] = (analyzer.pure_alias, param_idx)

    # Transitive fixpoint for interprocedural guard wrappers (e.g. f -> g -> h)
    changed = True
    while changed:
        changed = False
        for (path, fn), summary in summaries.items():
            pure, param_idx = pure_aliases[(path, fn)]
            for stmt in fn.body:
                if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)):
                    continue
                target = resolve_expr_target(stmt.value.func, path, exports, mod_imports)
                if target is None or target not in summaries:
                    continue
                callee = summaries[target]
                for idx in callee.dash_params:
                    arg = _call_arg_for_param(stmt.value, callee.params, idx)
                    if isinstance(arg, ast.Name) and arg.id in pure and arg.id in param_idx:
                        pidx = param_idx[arg.id]
                        if pidx not in summary.dash_params:
                            summary.dash_params.add(pidx)
                            changed = True
                for idx in callee.allow_params:
                    arg = _call_arg_for_param(stmt.value, callee.params, idx)
                    if isinstance(arg, ast.Name) and arg.id in pure and arg.id in param_idx:
                        pidx = param_idx[arg.id]
                        if pidx not in summary.allow_params:
                            summary.allow_params.add(pidx)
                            changed = True

    return exports, mod_imports, summaries


def _class_base_names(cls: ast.ClassDef) -> set[str]:
    names: set[str] = set()
    for b in cls.bases:
        if isinstance(b, ast.Name):
            names.add(b.id)
        elif isinstance(b, ast.Attribute):
            names.add(b.attr)
    return names


def _collect_schemas(modules: dict) -> _SchemaInfo:
    """Collect safe Enum classes and Pydantic BaseModel field constraints/validators."""
    safe_enums: set[str] = set()
    unsafe_enums: set[str] = set()
    model_constrained: dict[str, set[str]] = {}
    model_dash_guarded: dict[str, set[str]] = {}

    # Pass 1: Enum / StrEnum classes
    for path, (_, tree) in modules.items():
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            bases = _class_base_names(node)
            if not (bases & {"Enum", "StrEnum", "IntEnum"}):
                continue
            vals = []
            ok = True
            for stmt in node.body:
                if isinstance(stmt, ast.Assign):
                    if not isinstance(stmt.value, ast.Constant):
                        ok = False
                        break
                    v = stmt.value.value
                    if isinstance(v, str) and v.startswith("-"):
                        ok = False
                        break
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and v < 0:
                        ok = False
                        break
                    vals.append(v)
            if ok and vals:
                safe_enums.add(node.name)
            else:
                unsafe_enums.add(node.name)
    safe_enums -= unsafe_enums

    # Pass 2: Pydantic BaseModel subclasses
    for path, (source, tree) in modules.items():
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            bases = _class_base_names(node)
            if "BaseModel" not in bases:
                continue
            constrained_fields: set[str] = set()
            dash_fields: set[str] = set()
            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    fname = stmt.target.id
                    if _ann_is_constrained(stmt.annotation, safe_enums):
                        constrained_fields.add(fname)
                    elif _ann_is_dash_guarded(stmt.annotation, stmt.value):
                        dash_fields.add(fname)
                elif isinstance(stmt, FUNCTIONS):
                    validated_fields: list[str] = []
                    for dec in stmt.decorator_list:
                        if isinstance(dec, ast.Call):
                            dname = dec.func.attr if isinstance(dec.func, ast.Attribute) else getattr(dec.func, "id", "")
                            if dname in ("field_validator", "validator"):
                                for a in dec.args:
                                    s = _const_str(a)
                                    if s:
                                        validated_fields.append(s)
                    if not validated_fields:
                        continue
                    va = _FuncAnalyzer(
                        stmt, source, str(path), module_tree=tree,
                        require_raise_for_guards=True,
                    )
                    va._compute_pure_aliases()
                    va._collect_mitigations()
                    val_param = va.params[0] if va.params else None
                    if val_param and any(
                        m.kind in ("dash_check", "allowlist") and m.param == val_param
                        for m in va.mitigations
                    ):
                        dash_fields.update(validated_fields)
            if constrained_fields:
                if node.name in model_constrained:
                    model_constrained[node.name] &= constrained_fields
                else:
                    model_constrained[node.name] = constrained_fields
            if dash_fields:
                if node.name in model_dash_guarded:
                    model_dash_guarded[node.name] &= dash_fields
                else:
                    model_dash_guarded[node.name] = dash_fields

    return _SchemaInfo(
        safe_enums=safe_enums,
        model_constrained=model_constrained,
        model_dash_guarded=model_dash_guarded,
    )


def _scan_module(source, path, tree, paths, exports=None, mod_imports=None, summaries=None, schemas=None, q3_ctx=None) -> list[Candidate]:
    out: list[Candidate] = []
    module_url_consts = collect_module_url_consts(tree)
    for node in ast.walk(tree):
        if isinstance(node, FUNCTIONS):
            reach_chain = paths.get((path, node), ())
            is_tool = _is_tool_decorator(node) or len(reach_chain) == 1
            analyzer = _FuncAnalyzer(
                node, source, str(path), module_tree=tree,
                file_path=path, exports=exports, mod_imports=mod_imports,
                summaries=summaries, schemas=schemas,
            )
            out.extend(analyzer.run(is_tool, reach_chain))
            out.extend(scan_function_q3(
                node, source, str(path), is_tool, reach_chain, set(analyzer.constrained),
                module_url_consts=module_url_consts,
                q3_ctx=q3_ctx,
                cur_path=path,
            ))
            out.extend(scan_function_db(
                node, source, str(path), is_tool, reach_chain, set(analyzer.constrained),
                module_source=source,
            ))
    out.extend(scan_module_transport(tree, source, str(path)))
    return out


def _parse_ast_quiet(source: str, filename: str = "<unknown>") -> ast.AST:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(source, filename=filename)


def scan_source(source: str, path: str) -> list[Candidate]:
    tree = _parse_ast_quiet(source, filename=path)
    p = Path(path)
    modules = {p: (source, tree)}
    paths = tool_paths(modules, p.parent)
    exports, mod_imports, summaries = _build_summaries(modules, p.parent)
    schemas = _collect_schemas(modules)
    q3_ctx = build_q3_project_context(modules, p.parent)
    return _scan_module(source, p, tree, paths, exports, mod_imports, summaries, schemas, q3_ctx=q3_ctx)


def scan_files(files: list[Path], root: Path):
    """Read Python modules once and scan them with a shared call graph."""
    modules = {}
    errors = {}
    for path in files:
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            errors[path] = f"read error: {e}"
            continue
        try:
            modules[path] = source, _parse_ast_quiet(source, filename=str(path))
        except SyntaxError as e:
            errors[path] = f"syntax error: {e}"
    paths = tool_paths(modules, root)
    exports, mod_imports, summaries = _build_summaries(modules, root)
    schemas = _collect_schemas(modules)
    q3_ctx = build_q3_project_context(modules, root)
    for path in files:
        if path in errors:
            yield path, ScanResult(error=errors[path])
        else:
            source, tree = modules[path]
            yield path, ScanResult(_scan_module(source, path, tree, paths, exports, mod_imports, summaries, schemas, q3_ctx=q3_ctx))


def scan_file(path: Path) -> ScanResult:
    return next(scan_files([path], path.parent))[1]
