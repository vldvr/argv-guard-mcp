"""Static call paths from Python MCP decorators to subprocess helpers."""
from __future__ import annotations

import ast
import symtable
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


def _import_path(path, statement, root, modules):
    parts = statement.module.split('.') if statement.module else []
    if statement.level:
        if statement.level > len(path.parents):
            return None
        bases = [path.parents[statement.level - 1]]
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


def _is_tool(function):
    for decorator in function.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if isinstance(target, ast.Name) and target.id == 'tool':
            return True
        if isinstance(target, ast.Attribute) and target.attr == 'tool':
            return True
    return False


def tool_paths(modules, root: Path):
    """Return one shortest call path per reached, module-level function."""
    definitions = {}
    bindings_by_path = {}
    for path, (_, tree) in modules.items():
        bindings = _module_bindings(tree)
        bindings_by_path[path] = bindings
        definitions[path] = {node.name: node for node in tree.body
                             if isinstance(node, FUNCTIONS) and bindings[node.name] == 1}

    edges = {}
    roots = []
    for path, (source, tree) in modules.items():
        bindings = bindings_by_path[path]
        targets = {name: (path, fn) for name, fn in definitions[path].items()}
        if bindings['*']:
            targets.clear()
        else:
            for statement in tree.body:
                if not isinstance(statement, ast.ImportFrom):
                    continue
                imported = _import_path(path, statement, root, modules)
                if imported is None or bindings_by_path[imported]['*']:
                    continue
                for alias in statement.names:
                    name = alias.asname or alias.name
                    target = definitions[imported].get(alias.name)
                    if bindings[name] == 1 and target is not None:
                        targets[name] = imported, target

        try:
            symbols = symtable.symtable(source, str(path), 'exec')
        except SyntaxError:
            continue
        scopes = {(scope.get_name(), scope.get_lineno()): scope
                  for scope in symbols.get_children()}
        for name, fn in definitions[path].items():
            key = path, fn
            if _is_tool(fn):
                roots.append(key)
            scope = scopes.get((name, fn.lineno))
            if scope is None:
                continue
            globals_used = {symbol.get_name() for symbol in scope.get_symbols()
                            if symbol.is_global() and not symbol.is_declared_global()}
            edges[key] = list(dict.fromkeys(
                targets[node.func.id] for node in scope_nodes(fn.body)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in targets and node.func.id in globals_used
            ))

    paths = {key: (key[1].name,) for key in roots}
    pending = deque(roots)
    while pending:
        caller = pending.popleft()
        for callee in edges.get(caller, ()):
            if callee not in paths:
                paths[callee] = (*paths[caller], callee[1].name)
                pending.append(callee)
    return paths
