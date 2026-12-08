"""Database query injection & read_only guard bypass extractors for Python MCP servers.

Detects:
  - CWE-89:  String interpolation / concatenation of tool parameters into SQL queries
             (Postgres, MySQL, SQLite, DuckDB, ClickHouse, SQLAlchemy) without
             parameterization or identifier quoting.
  - CWE-89:  Bypassable read_only SQL guards: regex-based keyword denylists (without
             a real SQL AST parser like sqlglot/sqlparse or DB-level read-only mode)
             that miss COPY TO / ATTACH / LOAD EXTENSION, or incomplete `query_type`
             checks that miss schema writes (`query_type == 's'`).
  - CWE-943: String interpolation into Neo4j Cypher queries, or unsanitized raw
             dict / JSON.loads filters passed to MongoDB collection methods.
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate, fast_source_segment
from .python_reach import scope_nodes

_SQL_KEYWORD_RE = re.compile(
    r"\b(SELECT|INSERT\s+INTO|UPDATE\s+\w|DELETE\s+FROM|CREATE\s+(TABLE|VIEW|INDEX|DATABASE)|"
    r"DROP\s+(TABLE|VIEW|INDEX|DATABASE)|ALTER\s+TABLE|WITH\s+\w+\s+AS|SHOW\s+|DESCRIBE\s+|"
    r"COPY\s+|ATTACH\s+|PRAGMA\s+|TRUNCATE\s+)\b",
    re.I,
)
_CYPHER_KEYWORD_RE = re.compile(
    r"\b(MATCH\s*\(|OPTIONAL\s+MATCH|MERGE\s*\(|CREATE\s*\(|DETACH\s+DELETE|RETURN\s+)\b",
    re.I,
)
_SQL_EXEC_METHODS = {
    "execute", "executemany", "executescript", "query", "sql", "raw",
    "command", "fetch", "fetchrow", "fetchval", "fetchall", "fetchone",
    "execute_query", "run_query",
}
_CYPHER_EXEC_METHODS = {"run", "execute_query", "execute_read", "execute_write"}
_MONGO_METHODS = {
    "find", "find_one", "aggregate", "update_one", "update_many",
    "delete_one", "delete_many", "count_documents",
    "find_one_and_update", "find_one_and_delete", "find_one_and_replace",
}
_SQL_QUOTE_HELPERS = {
    "Identifier", "Literal", "SQL", "quote_ident", "quote_literal",
    "format_query_value", "escape_string", "escape_identifier", "escape",
    "quote", "sanitize_identifier", "validate_identifier",
}
_NOSQL_SANITIZE_RE = re.compile(
    r"(sanitize|strip_operator|check_operator|validate_filter|startswith\(\s*['\"]\$['\"]\s*\)|allowed_operators)",
    re.I,
)
_SQL_PARSER_RE = re.compile(r"\b(sqlglot|sqlparse|pglast|moz_sql_parser|SET\s+TRANSACTION\s+READ\s+ONLY|readonly\s*=\s*['\"]?1|read_only\s*=\s*True)\b", re.I)
_READONLY_WRITE_REGEX_RE = re.compile(r"(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE)", re.I)
_DANGEROUS_SQL_OPS_RE = re.compile(r"(COPY|ATTACH|LOAD|INSTALL)", re.I)


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _snippet(source: str, node: ast.AST, max_len: int = 100) -> str:
    s = fast_source_segment(source, node) or ""
    s = " ".join(s.split())
    return s[:max_len]


def _extract_static_text(node: ast.AST) -> str:
    """Concatenate all string literal fragments inside an expression (for keyword detection)."""
    parts: list[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            parts.append(n.value)
    return " ".join(parts)


def _is_dynamic_str_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _is_sql_quote_call(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        ch = _attr_chain(node.func)
        last = ch.split(".")[-1] if ch else ""
        if last in _SQL_QUOTE_HELPERS:
            return True
    return False


def _param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    a = fn.args
    names = [x.arg for x in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs)]
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return [n for n in names if n not in ("self", "cls", "ctx", "context", "client", "conn", "cursor", "session", "db")]


_MOD_DB_FLAGS_CACHE: dict[tuple[int, int, str], tuple[bool, bool]] = {}


def _module_db_flags(mod_src: str) -> tuple[bool, bool]:
    key = (id(mod_src), len(mod_src), mod_src[:32])
    cached = _MOD_DB_FLAGS_CACHE.get(key)
    if cached is not None:
        return cached
    has_sql_parser = bool(_SQL_PARSER_RE.search(mod_src))
    is_kv_cache_module = bool(
        re.search(r"\b(pymemcache|memcached|MemcachedConnectionManager)\b", mod_src, re.I)
        and not re.search(r"\b(pymongo|motor|mongoengine|bson)\b", mod_src, re.I)
    )
    if len(_MOD_DB_FLAGS_CACHE) > 32:
        _MOD_DB_FLAGS_CACHE.clear()
    _MOD_DB_FLAGS_CACHE[key] = (has_sql_parser, is_kv_cache_module)
    return has_sql_parser, is_kv_cache_module


def scan_function_db(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    source: str,
    file_path: str,
    is_tool: bool,
    reach_chain: tuple[str, ...],
    constrained: set[str],
    module_source: str = "",
) -> list[Candidate]:
    """Extract CWE-89 and CWE-943 candidates from one Python function."""
    out: list[Candidate] = []
    params = _param_names(fn)
    taint: dict[str, str] = {p: p for p in params}
    dynamic_sql_vars: dict[str, tuple[str, str]] = {}  # var -> (param, kind: "sql"|"cypher")
    raw_json_vars: dict[str, str] = {}  # var -> param (from json.loads(p) or dict-typed param)
    sql_safe_vars: set[str] = set()
    mitigations: list[Mitigation] = []

    # Check param annotations for dict/list/Any MongoDB filter params
    for arg in list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs):
        if arg.arg in taint and arg.annotation is not None:
            ann_src = _snippet(source, arg.annotation).lower().replace(" ", "")
            is_scalar_list = any(
                f"list[{t}]" in ann_src or f"sequence[{t}]" in ann_src
                for t in ("str", "int", "float", "bytes", "bool")
            )
            if not is_scalar_list and any(k in ann_src for k in ("dict", "mapping", "any", "list")):
                raw_json_vars[arg.arg] = arg.arg

    fn_src = fast_source_segment(source, fn) or ""
    mod_src = module_source or source
    has_nosql_sanitize = bool(_NOSQL_SANITIZE_RE.search(fn_src))
    has_sql_parser, is_kv_cache_module = _module_db_flags(mod_src)

    def _expr_taint(node: Optional[ast.AST], ignore_sql_safe: bool = True) -> Optional[str]:
        if node is None:
            return None
        if ignore_sql_safe and _is_sql_quote_call(node):
            return None
        if isinstance(node, ast.Name):
            if ignore_sql_safe and node.id in sql_safe_vars:
                return None
            return taint.get(node.id)
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    t = _expr_taint(v.value, ignore_sql_safe=ignore_sql_safe)
                    if t:
                        return t
            return None
        if isinstance(node, ast.BinOp):
            return _expr_taint(node.left, ignore_sql_safe=ignore_sql_safe) or _expr_taint(
                node.right, ignore_sql_safe=ignore_sql_safe
            )
        if isinstance(node, ast.Call):
            if ignore_sql_safe and _is_sql_quote_call(node):
                return None
            if isinstance(node.func, ast.Attribute):
                bt = _expr_taint(node.func.value, ignore_sql_safe=ignore_sql_safe)
                if bt:
                    return bt
            for a in node.args:
                t = _expr_taint(a, ignore_sql_safe=ignore_sql_safe)
                if t:
                    return t
            for kw in node.keywords:
                t = _expr_taint(kw.value, ignore_sql_safe=ignore_sql_safe)
                if t:
                    return t
            return None
        if isinstance(node, ast.Subscript):
            return _expr_taint(node.value, ignore_sql_safe=ignore_sql_safe)
        if isinstance(node, ast.Attribute):
            return _expr_taint(node.value, ignore_sql_safe=ignore_sql_safe)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for el in node.elts:
                t = _expr_taint(el, ignore_sql_safe=ignore_sql_safe)
                if t:
                    return t
            return None
        if isinstance(node, ast.GeneratorExp):
            return _expr_taint(node.elt, ignore_sql_safe=ignore_sql_safe)
        return None

    def _classify_dynamic_query(node: ast.AST) -> Optional[tuple[str, str]]:
        """Return (tainted_param, 'sql'|'cypher') if `node` dynamically builds a SQL/Cypher string."""
        if isinstance(node, ast.Name) and node.id in dynamic_sql_vars:
            return dynamic_sql_vars[node.id]
        if not _is_dynamic_str_expr(node):
            return None
        t = _expr_taint(node, ignore_sql_safe=True)
        if not t:
            return None
        txt = _extract_static_text(node)
        if _CYPHER_KEYWORD_RE.search(txt):
            return t, "cypher"
        if _SQL_KEYWORD_RE.search(txt):
            return t, "sql"
        return None

    def _make_cand(
        cwe: str,
        role: Role,
        sink_kind: str,
        subcommand: str,
        param: str,
        arg_node: ast.AST,
        line: int,
        extra_mitigs: Optional[list[Mitigation]] = None,
        force_reachable: bool = False,
    ) -> Candidate:
        reachable = bool(is_tool or reach_chain or force_reachable)
        grade = "resolved" if (is_tool or force_reachable) else ("call_only" if reach_chain else "")
        chain = list(reach_chain) if reach_chain else ([fn.name] if (is_tool or force_reachable) else [])
        tool = Tool(
            name=fn.name,
            params=params,
            is_mcp_tool=is_tool,
            file=file_path,
            line=fn.lineno,
            tool_reachable=reachable,
            reach_grade=grade,
            reach_chain=chain,
        )
        binary = "nosql" if cwe == "CWE-943" else "sql"
        argv = [
            ArgvElem(index=0, is_literal=True, literal_value=binary, role=Role.UNKNOWN, src=sink_kind),
            ArgvElem(
                index=1,
                is_literal=False,
                tainted=True,
                source_param=param,
                role=role,
                src=_snippet(source, arg_node),
            ),
        ]
        site = ExecSite(
            kind=sink_kind,
            binary=binary,
            binary_dynamic=False,
            argv=argv,
            file=file_path,
            line=line,
        )
        m_list = [m for m in mitigations if m.line is None or m.line <= line]
        if extra_mitigs:
            m_list.extend(extra_mitigs)
        return Candidate(
            tool=tool,
            site=site,
            subcommand=subcommand,
            mitigations=m_list,
            constrained_params=set(constrained),
            cwe=cwe,
        )

    # Pass 1: dataflow, guards, and weak read_only guard patterns
    for node in scope_nodes(fn.body):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if not isinstance(tgt, ast.Name):
                    continue
                if _is_sql_quote_call(node.value):
                    sql_safe_vars.add(tgt.id)
                    raw_t = _expr_taint(node.value, ignore_sql_safe=False)
                    if raw_t:
                        mitigations.append(Mitigation("sql_quote", _snippet(source, node.value), param=raw_t, line=node.lineno))
                else:
                    dyn = _classify_dynamic_query(node.value)
                    if dyn:
                        dynamic_sql_vars[tgt.id] = dyn
                        taint[tgt.id] = dyn[0]
                    else:
                        t = _expr_taint(node.value, ignore_sql_safe=True)
                        if t:
                            taint[tgt.id] = t
                            sql_safe_vars.discard(tgt.id)
                            if isinstance(node.value, ast.Call) and _attr_chain(node.value.func) in ("json.loads", "loads"):
                                raw_json_vars[tgt.id] = t
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            t = _expr_taint(node.value, ignore_sql_safe=True)
            if t:
                if node.target.id in dynamic_sql_vars:
                    dynamic_sql_vars[node.target.id] = (t, dynamic_sql_vars[node.target.id][1])
                else:
                    txt = _extract_static_text(node.value)
                    if _CYPHER_KEYWORD_RE.search(txt):
                        dynamic_sql_vars[node.target.id] = (t, "cypher")
                    elif _SQL_KEYWORD_RE.search(txt) or node.target.id.lower() in ("q", "sql", "query", "stmt"):
                        dynamic_sql_vars[node.target.id] = (t, "sql")

        # Allowlist / strict regex guard on params
        if isinstance(node, ast.If):
            test = node.test
            if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn)):
                t = _expr_taint(test.left, ignore_sql_safe=False)
                if t and isinstance(test.comparators[0], (ast.Set, ast.List, ast.Tuple, ast.Name)):
                    mitigations.append(Mitigation("allowlist", _snippet(source, test), param=t, line=node.lineno))
            call_node = test.operand if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) else test
            if isinstance(call_node, ast.Call):
                ch = _attr_chain(call_node.func)
                if ch in ("re.fullmatch", "re.match") and len(call_node.args) >= 2:
                    pat = _const_str(call_node.args[0]) or ""
                    t = _expr_taint(call_node.args[1], ignore_sql_safe=False)
                    if t and pat.startswith("^") and pat.endswith("$") and " " not in pat:
                        mitigations.append(Mitigation("regex_strict", _snippet(source, call_node), param=t, line=node.lineno))

                # Weak read_only regex denylist check:
                # e.g. `if re.search(r"\b(INSERT|UPDATE|DELETE|DROP)\b", query, re.I): raise`
                if ch in ("re.search", "re.match") and len(call_node.args) >= 2:
                    pat = _const_str(call_node.args[0]) or ""
                    if _READONLY_WRITE_REGEX_RE.search(pat) and not _DANGEROUS_SQL_OPS_RE.search(pat):
                        if any(w in fn.name.lower() for w in ("read_only", "readonly", "validate", "check", "is_write", "is_read", "query", "sql")):
                            t = _expr_taint(call_node.args[1], ignore_sql_safe=False) or "query"
                            extra = [Mitigation("sql_parser_readonly", "SQL parser/DB readonly present")] if has_sql_parser else []
                            out.append(_make_cand(
                                "CWE-89", Role.SQL_QUERY, ch, "weak_readonly_guard",
                                t, call_node, node.lineno, extra_mitigs=extra, force_reachable=True,
                            ))

            # Incomplete query_type check: `if summary.query_type == 'w':` missing `'s'` (schema writes)
            if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
                left_ch = _attr_chain(test.left)
                if left_ch.endswith("query_type") and _const_str(test.comparators[0]) == "w":
                    has_schema_check = any(_const_str(n) == "s" for n in ast.walk(fn))
                    if not has_schema_check:
                        out.append(_make_cand(
                            "CWE-89", Role.SQL_QUERY, "query_type_check", "weak_readonly_guard",
                            "query_type", test, node.lineno, force_reachable=True,
                        ))

        # Pass 2: DB execution sinks
        if not isinstance(node, ast.Call):
            continue
        ch = _attr_chain(node.func)
        last = ch.split(".")[-1] if ch else ""
        if not node.args:
            continue
        first_arg = node.args[0]

        # SQL / Cypher dynamic query sink
        if last in _SQL_EXEC_METHODS or last in _CYPHER_EXEC_METHODS:
            dyn = _classify_dynamic_query(first_arg)
            if dyn is not None:
                param, qkind = dyn
                if qkind == "cypher":
                    out.append(_make_cand(
                        "CWE-943", Role.NOSQL_QUERY, ch or last, "cypher_interpolation",
                        param, first_arg, node.lineno,
                    ))
                else:
                    out.append(_make_cand(
                        "CWE-89", Role.SQL_QUERY, ch or last, "sql_interpolation",
                        param, first_arg, node.lineno,
                    ))
                continue

        # MongoDB / NoSQL raw filter/pipeline sink
        if last in _MONGO_METHODS and not is_kv_cache_module and not ch.startswith(("re.", "str.", "os.", "path.", "Path.")):
            # Only flag when the first arg is a raw dict/list param or json.loads(param)
            raw_p: Optional[str] = None
            if isinstance(first_arg, ast.Name) and first_arg.id in raw_json_vars:
                raw_p = raw_json_vars[first_arg.id]
            elif isinstance(first_arg, ast.Call) and _attr_chain(first_arg.func) in ("json.loads", "loads"):
                raw_p = _expr_taint(first_arg, ignore_sql_safe=False)
            if raw_p:
                extra = [Mitigation("nosql_sanitize", "operator sanitization present")] if has_nosql_sanitize else []
                out.append(_make_cand(
                    "CWE-943", Role.NOSQL_QUERY, ch or last, "nosql_injection",
                    raw_p, first_arg, node.lineno, extra_mitigs=extra,
                ))

    return out
