"""Static analyzer for Python MCP servers.

Intraprocedural taint: tool-handler parameters are sources, argv lists passed to
subprocess/os exec calls are sinks. For each tainted argv element we record its
*role* (positional vs. value of an explicit flag vs. spliced option form) and any
mitigations present in the function. detect.py decides if that is a Finding.

Standard library only — no third-party dependencies.
"""
from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate, ScanResult
from .python_reach import FUNCTIONS, scope_nodes, tool_paths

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


class _FuncAnalyzer:
    def __init__(self, func: ast.AST, source: str, path: str):
        self.func = func
        self.source = source
        self.path = path
        self.params = self._param_names(func)
        self.tainted: set[str] = set(self.params)
        self.param_of: dict[str, str] = {p: p for p in self.params}
        self.list_elems: dict[str, list[ast.AST]] = {}
        self.mitigations: list[Mitigation] = []
        self.constrained: set[str] = set()
        # names that reach the sink UNCHANGED: the params themselves and pure
        # aliases (`y = x`). A guard on a derived value (`y = f(x)`) is not credited.
        self.pure_alias: set[str] = set(self.params)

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
        """Return the originating param name if expr depends on a tainted name."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.tainted:
                return self.param_of.get(sub.id, sub.id)
        return None

    def _collect_lists(self):
        """Track argv lists built via literal, then .append/.extend/`+= [...]`.

        Operations are applied in source order (lineno, col) so element ordering
        — which drives positional-vs-option-value roles — is preserved.
        """
        seeds: dict[str, list[ast.AST]] = {}
        ops: list[tuple[tuple[int, int], str, str, list[ast.AST]]] = []

        for node in ast.walk(self.func):
            if isinstance(node, ast.Assign) and isinstance(node.value, (ast.List, ast.Tuple)):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        seeds[tgt.id] = list(node.value.elts)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) \
                    and isinstance(node.op, ast.Add) and isinstance(node.value, (ast.List, ast.Tuple)):
                ops.append(((node.lineno, node.col_offset), "extend",
                            node.target.id, list(node.value.elts)))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name):
                name = node.func.value.id
                if node.func.attr == "append" and node.args:
                    ops.append(((node.lineno, node.col_offset), "append", name, [node.args[0]]))
                elif node.func.attr == "extend" and node.args \
                        and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    ops.append(((node.lineno, node.col_offset), "extend", name,
                                list(node.args[0].elts)))

        self.list_elems = {k: list(v) for k, v in seeds.items()}
        for _, _, name, elts in sorted(ops, key=lambda o: o[0]):
            if name in self.list_elems:
                self.list_elems[name].extend(elts)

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

    # ---- mitigations -------------------------------------------------------
    def _collect_mitigations(self):
        # schema-level Literal/Enum annotations on params
        a = self.func.args
        for grp in (a.posonlyargs, a.args, a.kwonlyargs):
            for arg in grp:
                ann = arg.annotation
                if ann is not None and self._is_enum_annotation(ann):
                    self.constrained.add(arg.arg)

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
        for node in self.func.body:
            if not isinstance(node, ast.If):
                continue
            # the reject must be UNCONDITIONAL: a `raise` among the top-level
            # statements of this if's body. A raise nested behind a further
            # condition, inside a nested function, or inside a try (which could
            # swallow it) does not count — so the guard genuinely rejects.
            if not any(isinstance(s, ast.Raise) for s in node.body):
                continue
            # record the guard's END line: a sink nested inside the guard body
            # (even one that also raises) must NOT be treated as protected by it.
            for pred in self._independent_rejectors(node.test):
                self._credit_guard(pred, node.end_lineno or node.lineno)

    def _independent_rejectors(self, test: ast.AST) -> list[ast.AST]:
        """Predicates that, on their own, make an `if <test>: raise` fire.

        `a or b` -> [a, b] (either disjunct alone triggers the raise). `a and b`
        triggers only when BOTH hold, so NEITHER disjunct governs the reject on its
        own — return nothing (a dash test buried in a conjunction is not a guard)."""
        if isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.Or):
                out: list[ast.AST] = []
                for v in test.values:
                    out.extend(self._independent_rejectors(v))
                return out
            return []  # And: no single predicate governs the reject
        return [test]

    def _credit_guard(self, pred: ast.AST, line: int) -> None:
        """Credit a dash_check / allowlist iff `pred` (true => reject) has the
        right polarity. A negated predicate flips it. `line` is the guard's source
        line, kept so run() can require the guard to precede the sink."""
        negated = False
        if isinstance(pred, ast.UnaryOp) and isinstance(pred.op, ast.Not):
            pred, negated = pred.operand, True

        # dash check: `if x.startswith('-'): raise` (a negated form would reject
        # NON-dash tokens — the opposite guard — so it is not credited). The
        # receiver must be the UNCHANGED value (param or pure alias): a guard on a
        # derived value `f(x)` does not protect the raw x that reaches the sink.
        if not negated and isinstance(pred, ast.Call) \
                and isinstance(pred.func, ast.Attribute) and pred.func.attr == "startswith" \
                and pred.args and _const_str(pred.args[0]) == "-" \
                and isinstance(pred.func.value, ast.Name) and pred.func.value.id in self.pure_alias:
            recv = pred.func.value
            self.mitigations.append(Mitigation(
                "dash_check", f"{recv.id}.startswith('-') guard governing a raise",
                param=self.param_of.get(recv.id, recv.id), line=line))
            return

        # allowlist: `if x not in ALLOWED: raise` rejects non-members. The mirror
        # `if x in BLOCKED: raise` is a DENYLIST on a raw value — it does not stop
        # other option tokens, so it is NOT credited as a clear. We clear ONLY when
        # the container is a resolvable constant of string literals none of which is
        # itself a dash-flag (otherwise the "allowlist" may admit an option token).
        if isinstance(pred, ast.Compare) and isinstance(pred.left, ast.Name) \
                and pred.left.id in self.pure_alias and len(pred.ops) == 1:
            op = pred.ops[0]
            rejects_nonmembers = (isinstance(op, ast.NotIn) and not negated) or \
                                 (isinstance(op, ast.In) and negated)
            if rejects_nonmembers and self._is_safe_allow_container(pred.comparators[0]):
                self.mitigations.append(Mitigation(
                    "allowlist", f"membership guard rejecting non-members of {pred.left.id}",
                    param=self.param_of.get(pred.left.id, pred.left.id), line=line))

    def _is_safe_allow_container(self, node: ast.AST) -> bool:
        """A constant list/tuple/set of string literals, none starting with '-'.

        A str container (substring test), a tainted/unresolvable expression, or any
        container holding a dash-flag is NOT a provable allowlist, so we don't clear."""
        if isinstance(node, ast.Name):  # resolve a local `ALLOWED = (...)` safely
            nm = node.id
            assigns = [n for n in ast.walk(self.func) if isinstance(n, ast.Assign)
                       and any(isinstance(t, ast.Name) and t.id == nm for t in n.targets)]
            augmented = any(isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)
                            and n.target.id == nm for n in ast.walk(self.func))
            mutated = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                          and isinstance(n.func.value, ast.Name) and n.func.value.id == nm
                          and n.func.attr in {"append", "extend", "add", "insert", "update", "__setitem__"}
                          for n in ast.walk(self.func))
            # only a name bound exactly once and never mutated is a provable constant
            if len(assigns) != 1 or augmented or mutated:
                return False
            node = assigns[0].value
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

    # ---- sinks -------------------------------------------------------------
    def _resolve_argv(self, call: ast.Call, is_varargs: bool) -> Optional[list[ast.AST]]:
        if is_varargs:
            # create_subprocess_exec(program, *args, **kw) -> argv is the positionals,
            # expanding *name when name is a tracked argv list
            out: list[ast.AST] = []
            for a in call.args:
                if isinstance(a, ast.Starred) and isinstance(a.value, ast.Name) \
                        and a.value.id in self.list_elems:
                    out.extend(self.list_elems[a.value.id])
                else:
                    out.append(a)
            return out or None
        if not call.args:
            return None
        first = call.args[0]
        if isinstance(first, (ast.List, ast.Tuple)):
            return list(first.elts)
        if isinstance(first, ast.Name) and first.id in self.list_elems:
            return list(self.list_elems[first.id])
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
            out.append(ArgvElem(
                index=i,
                is_literal=lit is not None,
                literal_value=lit,
                tainted=tainted_src is not None,
                source_param=tainted_src,
                role=role,
                src=ast.get_source_segment(self.source, el) or "",
            ))
            prev_literal_flag = lit if (lit is not None and lit.startswith("-")) else None
        return out, binary, binary_dynamic

    def _role_for(self, el: ast.AST, prev_literal_flag: Optional[str]) -> Role:
        # f"--opt={x}" or "--opt=" + x  -> option form
        if isinstance(el, ast.JoinedStr):
            head = next((_const_str(p) if isinstance(p, ast.Constant) else
                         (p.value if isinstance(p, ast.Constant) else None)
                         for p in el.values), None)
            first = el.values[0] if el.values else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str) \
                    and first.value.startswith("-"):
                return Role.OPTION_FORM
        if isinstance(el, ast.BinOp) and isinstance(el.op, ast.Add):
            left = _const_str(el.left)
            if left is not None and left.startswith("-"):
                return Role.OPTION_FORM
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
                synth = [ast.Constant(value="git"), ast.Constant(value=sub)] + arg_nodes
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


def _scan_module(source, path, tree, paths) -> list[Candidate]:
    out: list[Candidate] = []
    for node in ast.walk(tree):
        if isinstance(node, FUNCTIONS):
            analyzer = _FuncAnalyzer(node, source, str(path))
            out.extend(analyzer.run(_is_tool_decorator(node), paths.get((path, node), ())))
    return out


def scan_source(source: str, path: str) -> list[Candidate]:
    tree = ast.parse(source)
    paths = tool_paths({Path(path): (source, tree)}, Path(path).parent)
    return _scan_module(source, Path(path), tree, paths)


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
            modules[path] = source, ast.parse(source)
        except SyntaxError as e:
            errors[path] = f"syntax error: {e}"
    paths = tool_paths(modules, root)
    for path in files:
        if path in errors:
            yield path, ScanResult(error=errors[path])
        else:
            source, tree = modules[path]
            yield path, ScanResult(_scan_module(source, path, tree, paths))


def scan_file(path: Path) -> ScanResult:
    return next(scan_files([path], path.parent))[1]
