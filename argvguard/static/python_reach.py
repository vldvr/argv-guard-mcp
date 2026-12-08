"""Static call paths from Python MCP decorators to subprocess helpers."""
from __future__ import annotations

import ast
import symtable
import warnings
from collections import Counter, deque
from pathlib import Path

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*FUNCTIONS, ast.ClassDef, ast.Lambda, ast.ListComp, ast.SetComp,
           ast.DictComp, ast.GeneratorExp)


def scope_nodes(body):
    """Walk statements within one lexical scope, without entering nested scopes."""
    pending = list(reversed(body))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, _SCOPES):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _module_bindings(tree):
    bindings = Counter()
    for node in scope_nodes(tree.body):
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            bindings[node.name] += 1
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bindings.update(alias.asname or alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bindings[node.id] += 1
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            bindings[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            bindings[node.rest] += 1
    # Explicit global writes in function scopes can replace a module binding.
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            bindings.update(node.names)
    return bindings


def _module_path_from_parts(path: Path, parts: list[str], level: int, root: Path, modules) -> Path | None:
    if level:
        if level > len(path.parents):
            return None
        bases = [path.parents[level - 1]]
    else:
        bases = [root, root / 'src']
    matches = set()
    for base in bases:
        name = base.joinpath(*parts)
        candidates = [name / '__init__.py']
        if parts:
            candidates.append(name.with_suffix('.py'))
        matches.update(candidate for candidate in candidates
                       if candidate in modules)
    return matches.pop() if len(matches) == 1 else None


def _import_path(path, statement, root, modules):
    parts = statement.module.split('.') if statement.module else []
    return _module_path_from_parts(path, parts, statement.level, root, modules)


def resolve_module_symbols(modules, root: Path):
    """Resolve top-level function definitions, re-exports, and module aliases.

    Returns (definitions, exports_by_path, mod_imports_by_path):
    - definitions[path][name] = fn_node (defined directly in path, single-bound)
    - exports_by_path[path][name] = (def_path, fn_node) (local defs + transitive
      single-bound `from ... import ...` re-exports)
    - mod_imports_by_path[path][alias] = target_module_path (for `import a.b as m`
      and `from a import b as m` when `b` resolves to a module in `modules`)
    """
    definitions = {}
    bindings_by_path = {}
    exports = {}
    mod_imports = {}

    for path, (_, tree) in modules.items():
        bindings = _module_bindings(tree)
        bindings_by_path[path] = bindings
        local_defs = {node.name: node for node in tree.body
                      if isinstance(node, FUNCTIONS) and bindings[node.name] == 1}
        definitions[path] = local_defs
        exports[path] = {} if bindings['*'] else {
            name: (path, fn) for name, fn in local_defs.items()
        }
        mod_imports[path] = {}

    # Resolve module-level `import pkg.mod [as alias]` and `from pkg import mod [as alias]`
    for path, (_, tree) in modules.items():
        bindings = bindings_by_path[path]
        if bindings['*']:
            continue
        for statement in tree.body:
            if isinstance(statement, ast.Import):
                for alias in statement.names:
                    parts = alias.name.split('.')
                    bound = alias.asname or parts[0]
                    if bindings[bound] != 1:
                        continue
                    target_parts = parts if alias.asname else [parts[0]]
                    mod_path = _module_path_from_parts(path, target_parts, 0, root, modules)
                    if mod_path is not None:
                        mod_imports[path][bound] = mod_path
            elif isinstance(statement, ast.ImportFrom):
                base_parts = statement.module.split('.') if statement.module else []
                for alias in statement.names:
                    if alias.name == '*':
                        continue
                    bound = alias.asname or alias.name
                    if bindings[bound] != 1:
                        continue
                    sub_path = _module_path_from_parts(
                        path, base_parts + [alias.name], statement.level, root, modules
                    )
                    if sub_path is not None:
                        mod_imports[path][bound] = sub_path

    # Transitive fixpoint for `from mod import fn [as alias]` re-exports
    changed = True
    while changed:
        changed = False
        for path, (_, tree) in modules.items():
            bindings = bindings_by_path[path]
            if bindings['*']:
                continue
            for statement in tree.body:
                if not isinstance(statement, ast.ImportFrom):
                    continue
                imported = _import_path(path, statement, root, modules)
                if imported is None or bindings_by_path[imported]['*']:
                    continue
                for alias in statement.names:
                    if alias.name == '*':
                        continue
                    name = alias.asname or alias.name
                    if bindings[name] != 1 or name in exports[path]:
                        continue
                    target = exports[imported].get(alias.name)
                    if target is not None:
                        exports[path][name] = target
                        changed = True

    return definitions, exports, mod_imports


def resolve_expr_target(expr: ast.AST, path: Path, exports, mod_imports,
                        globals_used: set[str] | None = None):
    """Resolve `fn` or `mod.fn` to `(target_path, fn_node)` if statically known."""
    if isinstance(expr, ast.Name):
        if globals_used is not None and expr.id not in globals_used:
            return None
        return exports.get(path, {}).get(expr.id)
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        mod_name = expr.value.id
        if globals_used is not None and mod_name not in globals_used:
            return None
        mod_path = mod_imports.get(path, {}).get(mod_name)
        if mod_path is not None:
            return exports.get(mod_path, {}).get(expr.attr)
    return None


def _is_tool(function):
    for decorator in function.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if isinstance(target, ast.Name) and target.id == 'tool':
            return True
        if isinstance(target, ast.Attribute) and target.attr == 'tool':
            return True
    return False


def _collect_symtable_scopes(table):
    out = {}
    for child in table.get_children():
        out[(child.get_name(), child.get_lineno())] = child
        out.update(_collect_symtable_scopes(child))
    return out


_TOOL_HANDLER_KWS = ("implementation", "handler", "func", "fn", "callback")


def _registered_tool_arg(call: ast.Call):
    """Return the function expression registered by a tool registration call.

    Handles:
    - `*.tool(...)(fn)` / `tool(...)(fn)`
    - `*.add_tool(fn)` / `*.register_tool(fn)`
    - `ToolDefinition(..., implementation=fn)` / `Tool(..., handler=fn)`
      (unwrapping one decorator/adapter call like `wrap_repo_op(git_ops.git_pull)`).
    """
    func = call.func
    if isinstance(func, ast.Call):
        inner = func.func
        is_tool_call = (
            (isinstance(inner, ast.Attribute) and inner.attr == 'tool')
            or (isinstance(inner, ast.Name) and inner.id == 'tool')
        )
        if is_tool_call and call.args:
            return call.args[0]
        return None
    callee_name = ""
    if isinstance(func, ast.Attribute):
        callee_name = func.attr
    elif isinstance(func, ast.Name):
        callee_name = func.id
    if callee_name in ('add_tool', 'register_tool'):
        if call.args:
            return call.args[0]
        for kw in call.keywords:
            if kw.arg in _TOOL_HANDLER_KWS:
                return kw.value
        return None
    if 'tool' in callee_name.lower():
        for kw in call.keywords:
            if kw.arg in _TOOL_HANDLER_KWS:
                val = kw.value
                # Unwrap a single adapter call like `wrap_repo_op(git_ops.git_pull)`
                if isinstance(val, ast.Call) and val.args:
                    return val.args[0]
                return val
    return None


def _edges_for_function(fn, scope, path, exports, mod_imports):
    if scope is None:
        return []
    globals_used = {symbol.get_name() for symbol in scope.get_symbols()
                    if symbol.is_global() and not symbol.is_declared_global()}
    out = []
    for node in scope_nodes(fn.body):
        if isinstance(node, ast.Call):
            target = resolve_expr_target(node.func, path, exports, mod_imports, globals_used)
            if target is not None:
                out.append(target)
    return list(dict.fromkeys(out))


def _dispatch_dict_targets(tree: ast.AST, path: Path, exports, mod_imports):
    """Collect function targets from module/function-level tool dispatch dicts
    like `TOOL_HANDLERS = {"pull": git_ops.git_pull}`."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            names = [t.id.lower() for t in node.targets if isinstance(t, ast.Name)]
            if not any('tool' in n or 'handler' in n or 'dispatch' in n for n in names):
                continue
            for val in node.value.values:
                if val is None:
                    continue
                expr = val.args[0] if isinstance(val, ast.Call) and val.args else val
                target = resolve_expr_target(expr, path, exports, mod_imports)
                if target is not None:
                    found.append(target)
    return found


def tool_paths(modules, root: Path):
    """Return one shortest call path per reached function."""
    definitions, exports, mod_imports = resolve_module_symbols(modules, root)

    edges = {}
    roots = []
    dispatch_candidates = []
    has_explicit_tool_entry = False

    for path, (source, tree) in modules.items():
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                symbols = symtable.symtable(source, str(path), 'exec')
        except SyntaxError:
            continue
        scopes = _collect_symtable_scopes(symbols)
        top_fns = set(definitions[path].values())

        for name, fn in definitions[path].items():
            key = path, fn
            if _is_tool(fn):
                roots.append(key)
                has_explicit_tool_entry = True
            edges[key] = _edges_for_function(
                fn, scopes.get((name, fn.lineno)), path, exports, mod_imports
            )

        # Module-level dynamic registrations: mcp.tool()(fn), mcp.add_tool(fn),
        # ToolDefinition(implementation=fn)
        for node in scope_nodes(tree.body):
            if isinstance(node, ast.Call):
                arg = _registered_tool_arg(node)
                if arg is not None:
                    target = resolve_expr_target(arg, path, exports, mod_imports)
                    if target is not None:
                        roots.append(target)
                        has_explicit_tool_entry = True

        # Nested @*.tool() handlers and dynamic registrations inside factory/register_* functions.
        for fn in ast.walk(tree):
            if not isinstance(fn, FUNCTIONS):
                continue
            scope = scopes.get((fn.name, fn.lineno))
            if fn not in top_fns and _is_tool(fn):
                key = path, fn
                roots.append(key)
                has_explicit_tool_entry = True
                edges[key] = _edges_for_function(fn, scope, path, exports, mod_imports)

            if scope is None:
                continue
            local_defs = {}
            reg_calls = []
            for node in scope_nodes(fn.body):
                if isinstance(node, FUNCTIONS):
                    local_defs[node.name] = node
                elif isinstance(node, ast.Call):
                    arg = _registered_tool_arg(node)
                    if arg is not None:
                        reg_calls.append(arg)
            if not reg_calls:
                continue
            globals_used = {symbol.get_name() for symbol in scope.get_symbols()
                            if symbol.is_global() and not symbol.is_declared_global()}
            for arg in reg_calls:
                target = resolve_expr_target(arg, path, exports, mod_imports, globals_used)
                if target is not None:
                    roots.append(target)
                    has_explicit_tool_entry = True
                elif isinstance(arg, ast.Name) and arg.id in local_defs:
                    local_fn = local_defs[arg.id]
                    local_key = path, local_fn
                    roots.append(local_key)
                    has_explicit_tool_entry = True
                    if local_key not in edges:
                        edges[local_key] = _edges_for_function(
                            local_fn, scopes.get((local_fn.name, local_fn.lineno)),
                            path, exports, mod_imports,
                        )

        dispatch_candidates.extend(_dispatch_dict_targets(tree, path, exports, mod_imports))

    if has_explicit_tool_entry:
        roots.extend(dispatch_candidates)

    roots = list(dict.fromkeys(roots))
    paths = {key: (key[1].name,) for key in roots}
    pending = deque(roots)
    while pending:
        caller = pending.popleft()
        for callee in edges.get(caller, ()):
            if callee not in paths:
                paths[callee] = (*paths[caller], callee[1].name)
                pending.append(callee)
    return paths
