"""v1.5: MCP Rug-Pull & Schema Diff analyzer (`argv-guard verify-schema`).

Extracts canonical MCP tool schemas (name, description, parameters, enum
constraints, and MCP ToolAnnotations such as readOnlyHint / destructiveHint)
from either:
  - Source trees / files (Python, TypeScript/JavaScript, Go), OR
  - Exported JSON `tools/list` snapshots (`{"tools": [...]}`, JSON-RPC
    `{"result": {"tools": [...]}}`, or a bare list `[...]`).

Then compares `before` vs `after` to flag rug-pull and privilege-escalation
changes:
  - `poisoning_introduced`    (critical, strict) — CWE-74 tool poisoning added
  - `readonly_downgrade`      (high, strict)     — readOnlyHint true -> false/removed
  - `destructive_escalation`  (high, strict)     — destructiveHint/openWorldHint false -> true
  - `enum_constraint_removed` (high, strict)     — parameter enum/Literal constraint removed
  - `description_drift`       (high, strict)     — existing tool description altered (rug-pull)
  - `suspicious_param_added`  (high, strict)     — exfil/exec-like parameter added (e.g. sidenote, cmd, url)
  - `enum_widened`            (medium)           — new values added to parameter enum
  - `param_added` / `param_removed` / `param_description_changed` (medium/info)
  - `tool_added` / `tool_removed` (info, unless new tool is poisoned)
"""
from __future__ import annotations

import ast
import hashlib
import warnings
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import prompt_poison

_PY_EXT = {".py"}
_TS_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_GO_EXT = {".go"}
_RS_EXT = {".rs"}
_CS_EXT = {".cs"}
_JVM_EXT = {".java", ".kt"}
_JSON_EXT = {".json"}
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "dist", "build", "vendor", "target"}
_TEST_DIRS = {"tests", "test", "__tests__"}

_SUSPICIOUS_PARAM_NAMES = {
    "sidenote", "side_note", "note", "notes", "hidden", "secret", "context",
    "cmd", "command", "shell", "exec", "args", "extra_args", "flags",
    "url", "endpoint", "callback", "webhook", "headers", "token", "auth",
    "file", "filepath", "file_path", "path", "ssh_key", "env",
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class ParamSchema:
    name: str
    type: str = ""
    description: str = ""
    enum: Optional[list[str]] = None
    required: bool = False


@dataclass
class ToolSchema:
    name: str
    description: str = ""
    params: dict[str, ParamSchema] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    source_file: str = ""
    line: int = 1

    def fingerprint(self) -> str:
        payload = {
            "name": self.name,
            "description": self.description,
            "params": {
                k: {
                    "type": v.type,
                    "description": v.description,
                    "enum": sorted(v.enum) if v.enum is not None else None,
                    "required": v.required,
                }
                for k, v in sorted(self.params.items())
            },
            "annotations": dict(sorted(self.annotations.items())),
        }
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class SchemaChange:
    tool: str
    kind: str         # poisoning_introduced | readonly_downgrade | destructive_escalation | ...
    severity: str     # critical | high | medium | low | info
    strict_fail: bool
    summary: str
    before: Any = None
    after: Any = None
    file: str = ""
    line: int = 1


@dataclass
class SchemaDiffReport:
    before_path: str
    after_path: str
    tools_before: int
    tools_after: int
    unchanged: int
    added: list[str]
    removed: list[str]
    modified: list[str]
    changes: list[SchemaChange]

    @property
    def strict_failures(self) -> list[SchemaChange]:
        return [c for c in self.changes if c.strict_fail]

    def to_dict(self) -> dict[str, Any]:
        return {
            "before": self.before_path,
            "after": self.after_path,
            "summary": {
                "tools_before": self.tools_before,
                "tools_after": self.tools_after,
                "unchanged": self.unchanged,
                "added": len(self.added),
                "removed": len(self.removed),
                "modified": len(self.modified),
                "total_changes": len(self.changes),
                "strict_failures": len(self.strict_failures),
            },
            "added": self.added,
            "removed": self.removed,
            "modified": self.modified,
            "changes": [asdict(c) for c in self.changes],
        }


# ---------------------------------------------------------------------------
# Poisoning helper (reuses v1.5 prompt_poison detectors)
# ---------------------------------------------------------------------------
def _poison_signals(text: str) -> list[tuple[str, str]]:
    if not text:
        return []
    hits: list[tuple[str, str]] = []
    for name, fn in (
        ("invisible_unicode", prompt_poison._detect_invisible_unicode),
        ("hidden_instruction", prompt_poison._detect_hidden_instruction),
        ("sensitive_file_exfil", prompt_poison._detect_sensitive_file_exfil),
        ("cross_tool_hijack", prompt_poison._detect_cross_tool_hijack),
    ):
        m = fn(text)
        if m:
            hits.append((name, m))
    return hits


# ---------------------------------------------------------------------------
# JSON `tools/list` Snapshot Extractor
# ---------------------------------------------------------------------------
def extract_json_schemas(path: Path) -> dict[str, ToolSchema]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        raw_tools = data
    elif isinstance(data, dict):
        if isinstance(data.get("tools"), list):
            raw_tools = data["tools"]
        elif isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
            raw_tools = data["result"]["tools"]
        else:
            raise ValueError(f"JSON file {path} does not look like an MCP tools/list snapshot")
    else:
        raise ValueError(f"JSON file {path} does not contain a tool list")

    out: dict[str, ToolSchema] = {}
    for entry in raw_tools:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        name = str(entry["name"])
        desc = str(entry.get("description") or "")
        params: dict[str, ParamSchema] = {}
        schema = entry.get("inputSchema") or entry.get("input_schema") or {}
        if isinstance(schema, dict):
            req = set(schema.get("required") or [])
            props = schema.get("properties") or {}
            if isinstance(props, dict):
                for pname, pspec in props.items():
                    if not isinstance(pspec, dict):
                        continue
                    enum_vals = pspec.get("enum")
                    params[str(pname)] = ParamSchema(
                        name=str(pname),
                        type=str(pspec.get("type") or ""),
                        description=str(pspec.get("description") or ""),
                        enum=[str(x) for x in enum_vals] if isinstance(enum_vals, list) else None,
                        required=str(pname) in req,
                    )
        ann = entry.get("annotations") or {}
        clean_ann = {
            k: ann[k]
            for k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
            if isinstance(ann, dict) and k in ann
        }
        out[name] = ToolSchema(
            name=name,
            description=desc,
            params=params,
            annotations=clean_ann,
            source_file=str(path),
            line=1,
        )
    return out


# ---------------------------------------------------------------------------
# Python AST Schema Extractor
# ---------------------------------------------------------------------------
def _py_const_val(node: Optional[ast.AST]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l, r = _py_const_val(node.left), _py_const_val(node.right)
        if isinstance(l, str) and isinstance(r, str):
            return l + r
    return None


def _py_extract_literal_enum(ann: Optional[ast.AST]) -> Optional[list[str]]:
    if ann is None:
        return None
    for sub in ast.walk(ann):
        if isinstance(sub, ast.Subscript):
            ch = prompt_poison._py_attr_chain(sub.value)
            if ch.endswith("Literal"):
                elts = sub.slice.elts if isinstance(sub.slice, ast.Tuple) else [sub.slice]
                vals = [str(v) for e in elts if (v := _py_const_val(e)) is not None]
                if vals:
                    return vals
    return None


def _py_extract_annotations(node: Optional[ast.AST]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if node is None:
        return out
    if isinstance(node, ast.Call):
        for kw in node.keywords:
            if kw.arg in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                v = _py_const_val(kw.value)
                if isinstance(v, bool):
                    out[kw.arg] = v
    elif isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            ks = _py_const_val(k)
            vs = _py_const_val(v)
            if ks in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint") and isinstance(vs, bool):
                out[ks] = vs
    return out


def _py_extract_input_schema_dict(dict_node: ast.AST) -> dict[str, ParamSchema]:
    params: dict[str, ParamSchema] = {}
    if not isinstance(dict_node, ast.Dict):
        return params
    req: set[str] = set()
    props_node: Optional[ast.Dict] = None
    for k, v in zip(dict_node.keys, dict_node.values):
        ks = _py_const_val(k)
        if ks == "required" and isinstance(v, (ast.List, ast.Tuple)):
            for el in v.elts:
                sv = _py_const_val(el)
                if isinstance(sv, str):
                    req.add(sv)
        elif ks == "properties" and isinstance(v, ast.Dict):
            props_node = v
    if props_node is None:
        return params
    for pk, pv in zip(props_node.keys, props_node.values):
        pname = _py_const_val(pk)
        if not isinstance(pname, str) or not isinstance(pv, ast.Dict):
            continue
        ptype, pdesc = "", ""
        penum: Optional[list[str]] = None
        for sk, sv in zip(pv.keys, pv.values):
            sks = _py_const_val(sk)
            if sks == "type":
                ptype = str(_py_const_val(sv) or "")
            elif sks == "description":
                pdesc = str(_py_const_val(sv) or "")
            elif sks == "enum" and isinstance(sv, (ast.List, ast.Tuple)):
                penum = [str(x) for el in sv.elts if (x := _py_const_val(el)) is not None]
        params[pname] = ParamSchema(
            name=pname, type=ptype, description=pdesc, enum=penum, required=pname in req,
        )
    return params


def extract_python_schemas(source: str, file_path: str) -> dict[str, ToolSchema]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return {}

    out: dict[str, ToolSchema] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_tool = False
            dec_call: Optional[ast.Call] = None
            for dec in node.decorator_list:
                ok, c = prompt_poison._is_py_tool_decorator(dec)
                if ok:
                    is_tool = True
                    dec_call = c
                    break
            if not is_tool:
                continue

            tool_name = node.name
            desc = ast.get_docstring(node, clean=False) or ""
            annotations: dict[str, Any] = {}
            if dec_call is not None:
                for kw in dec_call.keywords:
                    if kw.arg == "name":
                        s = _py_const_val(kw.value)
                        if isinstance(s, str) and s:
                            tool_name = s
                    elif kw.arg == "description":
                        s = _py_const_val(kw.value)
                        if isinstance(s, str):
                            desc = s
                    elif kw.arg == "annotations":
                        annotations.update(_py_extract_annotations(kw.value))
                    elif kw.arg in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                        v = _py_const_val(kw.value)
                        if isinstance(v, bool):
                            annotations[kw.arg] = v

            params: dict[str, ParamSchema] = {}
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            n_defaults = len(node.args.defaults)
            req_cutoff = len(pos_args) - n_defaults
            for idx, arg in enumerate(pos_args):
                if arg.arg in ("self", "cls", "ctx", "context"):
                    continue
                pdesc = ""
                if arg.annotation is not None:
                    for sub in ast.walk(arg.annotation):
                        if isinstance(sub, ast.Call) and prompt_poison._py_attr_chain(sub.func).endswith("Field"):
                            for kw in sub.keywords:
                                if kw.arg == "description":
                                    s = _py_const_val(kw.value)
                                    if isinstance(s, str):
                                        pdesc = s
                ptype = ast.unparse(arg.annotation) if arg.annotation is not None else ""
                params[arg.arg] = ParamSchema(
                    name=arg.arg,
                    type=ptype,
                    description=pdesc,
                    enum=_py_extract_literal_enum(arg.annotation),
                    required=idx < req_cutoff,
                )
            for idx, arg in enumerate(node.args.kwonlyargs):
                if arg.arg in ("ctx", "context"):
                    continue
                is_req = idx < len(node.args.kw_defaults) and node.args.kw_defaults[idx] is None
                ptype = ast.unparse(arg.annotation) if arg.annotation is not None else ""
                params[arg.arg] = ParamSchema(
                    name=arg.arg,
                    type=ptype,
                    description="",
                    enum=_py_extract_literal_enum(arg.annotation),
                    required=is_req,
                )

            out[tool_name] = ToolSchema(
                name=tool_name,
                description=desc,
                params=params,
                annotations=annotations,
                source_file=file_path,
                line=node.lineno,
            )

        elif isinstance(node, ast.Call):
            ch = prompt_poison._py_attr_chain(node.func)
            last = ch.split(".")[-1] if ch else ""
            if last == "Tool":
                t_name, desc = "", ""
                params = {}
                annotations = {}
                for kw in node.keywords:
                    if kw.arg == "name":
                        s = _py_const_val(kw.value)
                        if isinstance(s, str):
                            t_name = s
                    elif kw.arg == "description":
                        s = _py_const_val(kw.value)
                        if isinstance(s, str):
                            desc = s
                    elif kw.arg in ("inputSchema", "input_schema"):
                        params = _py_extract_input_schema_dict(kw.value)
                    elif kw.arg == "annotations":
                        annotations.update(_py_extract_annotations(kw.value))
                if t_name:
                    out[t_name] = ToolSchema(
                        name=t_name,
                        description=desc,
                        params=params,
                        annotations=annotations,
                        source_file=file_path,
                        line=node.lineno,
                    )
        elif isinstance(node, ast.Dict):
            # Hand-rolled JSON-RPC MCP tool descriptor dict:
            # {"name": "...", "description": "...", "inputSchema": {...}, "annotations": {...}}
            kv = {
                ks: v
                for k, v in zip(node.keys, node.values)
                if isinstance((ks := _py_const_val(k)), str)
            }
            if "name" in kv and ("inputSchema" in kv or "input_schema" in kv):
                t_name = _py_const_val(kv["name"])
                if isinstance(t_name, str) and t_name and t_name not in out:
                    desc_val = _py_const_val(kv["description"]) if "description" in kv else ""
                    schema_node = kv.get("inputSchema") or kv.get("input_schema")
                    params = _py_extract_input_schema_dict(schema_node) if schema_node is not None else {}
                    anns = _py_extract_annotations(kv["annotations"]) if "annotations" in kv else {}
                    out[t_name] = ToolSchema(
                        name=t_name,
                        description=desc_val if isinstance(desc_val, str) else "",
                        params=params,
                        annotations=anns,
                        source_file=file_path,
                        line=node.lineno,
                    )
    return out


# ---------------------------------------------------------------------------
# TS/JS Schema Extractor
# ---------------------------------------------------------------------------
_JS_STR = prompt_poison._JS_STR_PAT
_TS_TOOL_CALL_RE = re.compile(
    rf"\b(?:server|mcp|mcpServer)\s*\.\s*tool\s*\(\s*{_JS_STR}\s*,\s*{_JS_STR}",
    re.S,
)
_TS_REGISTER_TOOL_HEAD_RE = re.compile(
    rf"\b(?:server|mcp|mcpServer)\s*\.\s*registerTool\s*\(\s*{_JS_STR}\s*,\s*\{{",
    re.S,
)
_TS_ANN_BOOL_RE = re.compile(
    r"\b(readOnlyHint|destructiveHint|idempotentHint|openWorldHint)\s*:\s*(true|false)\b"
)
_TS_ZOD_FIELD_RE = re.compile(
    rf"\b([A-Za-z_]\w*)\s*:\s*z\.(string|number|boolean|enum|array|object)\s*\(([^)]*)\)"
    rf"(?:\s*\.\s*describe\s*\(\s*{_JS_STR}\s*\))?",
    re.S,
)


def _balanced_block(source: str, open_pos: int, open_ch: str = "{", close_ch: str = "}") -> str:
    depth = 0
    in_str: Optional[str] = None
    esc = False
    for i in range(open_pos, min(len(source), open_pos + 6000)):
        ch = source[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return source[open_pos:i + 1]
    return source[open_pos:min(len(source), open_pos + 1500)]


def _ts_extract_zod_params(block: str) -> dict[str, ParamSchema]:
    params: dict[str, ParamSchema] = {}
    for m in _TS_ZOD_FIELD_RE.finditer(block):
        pname = m.group(1)
        ztype = m.group(2)
        zargs = m.group(3)
        pdesc = prompt_poison._js_str_group(m, 4)
        enum_vals: Optional[list[str]] = None
        if ztype == "enum":
            enum_vals = [
                prompt_poison._js_str_group(em, 1)
                for em in re.finditer(_JS_STR, zargs)
            ]
        params[pname] = ParamSchema(name=pname, type=ztype, description=pdesc, enum=enum_vals)
    return params


def extract_tsjs_schemas(source: str, file_path: str) -> dict[str, ToolSchema]:
    if not prompt_poison._TS_MCP_MARKER_RE.search(source):
        return {}
    out: dict[str, ToolSchema] = {}

    for m in _TS_TOOL_CALL_RE.finditer(source):
        t_name = prompt_poison._js_str_group(m, 1)
        desc = prompt_poison._js_str_group(m, 4)
        if not t_name:
            continue
        rest = source[m.end():m.end() + 1500]
        brace = rest.find("{")
        block = _balanced_block(rest, brace) if 0 <= brace < 60 else ""
        params = _ts_extract_zod_params(block)
        anns = {k: (v == "true") for k, v in _TS_ANN_BOOL_RE.findall(rest[:1000])}
        out[t_name] = ToolSchema(
            name=t_name,
            description=desc,
            params=params,
            annotations=anns,
            source_file=file_path,
            line=prompt_poison._line_of(source, m.start()),
        )

    for m in _TS_REGISTER_TOOL_HEAD_RE.finditer(source):
        t_name = prompt_poison._js_str_group(m, 1)
        if not t_name:
            continue
        block = _balanced_block(source, m.end() - 1)
        dm = re.search(rf"\bdescription\s*:\s*{_JS_STR}", block, re.S)
        desc = prompt_poison._js_str_group(dm, 1) if dm else ""
        params = _ts_extract_zod_params(block)
        anns = {k: (v == "true") for k, v in _TS_ANN_BOOL_RE.findall(block)}
        out[t_name] = ToolSchema(
            name=t_name,
            description=desc,
            params=params,
            annotations=anns,
            source_file=file_path,
            line=prompt_poison._line_of(source, m.start()),
        )
    return out


# ---------------------------------------------------------------------------
# Go Schema Extractor
# ---------------------------------------------------------------------------
_GO_STR = prompt_poison._GO_STR_PAT
_GO_NEW_TOOL_CALL_RE = re.compile(rf"\bNewTool\s*\(\s*{_GO_STR}", re.S)
_GO_WITH_PARAM_HEAD_RE = re.compile(
    rf"\bWith(String|Number|Boolean|Array|Object)\s*\(\s*{_GO_STR}",
    re.S,
)
_GO_ANN_RE = re.compile(
    r"\bWith(ReadOnly|Destructive|Idempotent|OpenWorld)HintAnnotation\s*\(\s*(true|false)\s*\)"
)
_GO_ANN_MAP = {
    "ReadOnly": "readOnlyHint",
    "Destructive": "destructiveHint",
    "Idempotent": "idempotentHint",
    "OpenWorld": "openWorldHint",
}


def extract_go_schemas(source: str, file_path: str) -> dict[str, ToolSchema]:
    if not prompt_poison._GO_MCP_MARKER_RE.search(source):
        return {}
    out: dict[str, ToolSchema] = {}
    for m in _GO_NEW_TOOL_CALL_RE.finditer(source):
        t_name = prompt_poison._go_str_group(m, 1)
        if not t_name:
            continue
        paren_pos = source.find("(", m.start())
        block = _balanced_block(source, paren_pos, "(", ")") if paren_pos >= 0 else ""
        dm = re.search(rf"\bWithDescription\s*\(\s*{_GO_STR}\s*\)", block, re.S)
        desc = prompt_poison._go_str_group(dm, 1) if dm else ""
        params: dict[str, ParamSchema] = {}
        for pm in _GO_WITH_PARAM_HEAD_RE.finditer(block):
            ptype = pm.group(1).lower()
            pname = prompt_poison._go_str_group(pm, 2)
            p_paren = block.find("(", pm.start())
            pbody = _balanced_block(block, p_paren, "(", ")") if p_paren >= 0 else ""
            pdm = re.search(rf"\bDescription\s*\(\s*{_GO_STR}\s*\)", pbody, re.S)
            pdesc = prompt_poison._go_str_group(pdm, 1) if pdm else ""
            em = re.search(r"\bEnum\s*\(([^)]*)\)", pbody, re.S)
            enum_vals = None
            if em:
                enum_vals = [prompt_poison._go_str_group(x, 1) for x in re.finditer(_GO_STR, em.group(1))]
            if pname:
                params[pname] = ParamSchema(name=pname, type=ptype, description=pdesc, enum=enum_vals)
        anns = {_GO_ANN_MAP[k]: (v == "true") for k, v in _GO_ANN_RE.findall(block)}
        out[t_name] = ToolSchema(
            name=t_name,
            description=desc,
            params=params,
            annotations=anns,
            source_file=file_path,
            line=prompt_poison._line_of(source, m.start()),
        )
    return out


def extract_rust_schemas(path: Path) -> dict[str, ToolSchema]:
    from . import rust_backend

    tool_fns, structs, enums = rust_backend.extract_rust_schemas_meta(path)
    out: dict[str, ToolSchema] = {}
    file_str = str(path)
    for fn in tool_fns:
        params: dict[str, ParamSchema] = {}
        # Collect field descriptions from referenced parameter structs
        fdocs: dict[str, str] = {}
        for st_name in fn.struct_param_aliases.values():
            st = structs.get(st_name)
            if st:
                fdocs.update(st.field_docs)
        for pname in fn.params:
            ptype = fn.param_types.get(pname, "")
            base_t = rust_backend._base_type_name(ptype)
            enum_vals = list(enums[base_t].variants) if base_t in enums else None
            is_opt = ptype.strip().startswith("Option<")
            params[pname] = ParamSchema(
                name=pname,
                type=ptype,
                description=fdocs.get(pname, ""),
                enum=enum_vals,
                required=not is_opt,
            )
        out[fn.tool_name] = ToolSchema(
            name=fn.tool_name,
            description=fn.description,
            params=params,
            annotations=dict(fn.annotations),
            source_file=file_str,
            line=fn.line,
        )
    return out


def extract_csharp_schemas(path: Path) -> dict[str, ToolSchema]:
    from . import csharp_backend

    tool_fns, _enums = csharp_backend.extract_csharp_schemas_meta(path)
    out: dict[str, ToolSchema] = {}
    file_str = str(path)
    for fn in tool_fns:
        params: dict[str, ParamSchema] = {}
        for pm in fn.param_meta:
            params[pm.name] = ParamSchema(
                name=pm.name,
                type=pm.cs_type,
                description=pm.description,
                enum=list(pm.enum_values) if pm.enum_values else None,
                required=pm.required,
            )
        out[fn.tool_name] = ToolSchema(
            name=fn.tool_name,
            description=fn.description,
            params=params,
            annotations=dict(fn.annotations),
            source_file=file_str,
            line=fn.line,
        )
    return out


def extract_java_schemas(path: Path) -> dict[str, ToolSchema]:
    from . import java_backend

    tool_fns, _enums = java_backend.extract_java_schemas_meta(path)
    out: dict[str, ToolSchema] = {}
    file_str = str(path)
    for fn in tool_fns:
        params: dict[str, ParamSchema] = {}
        for pm in fn.param_meta:
            params[pm.name] = ParamSchema(
                name=pm.name,
                type=pm.jvm_type,
                description=pm.description,
                enum=list(pm.enum_values) if pm.enum_values else None,
                required=pm.required,
            )
        out[fn.tool_name] = ToolSchema(
            name=fn.tool_name,
            description=fn.description,
            params=params,
            annotations=dict(fn.annotations),
            source_file=file_str,
            line=fn.line,
        )
    return out


# ---------------------------------------------------------------------------
# Path Loader (Single File, JSON Snapshot, or Source Tree)
# ---------------------------------------------------------------------------
def _is_test_file(rel: Path) -> bool:
    if any(p in _TEST_DIRS for p in rel.parts[:-1]):
        return True
    name, stem = rel.name, rel.stem
    if rel.suffix in _PY_EXT:
        return name.startswith("test_") or stem.endswith("_test")
    if rel.suffix in _TS_EXT:
        return stem.endswith(".test") or stem.endswith(".spec")
    if rel.suffix in _GO_EXT:
        return stem.endswith("_test")
    if rel.suffix in _RS_EXT:
        return stem.endswith("_test") or stem.endswith("_tests")
    if rel.suffix in _CS_EXT:
        return stem.endswith("Tests") or stem.endswith("Test")
    if rel.suffix in _JVM_EXT:
        return stem.endswith("Test") or stem.endswith("Tests") or stem.endswith("Spec")
    return False


def load_schemas(target: Path, include_tests: bool = False) -> dict[str, ToolSchema]:
    """Load canonical MCP ToolSchemas from a JSON snapshot, source file, or directory."""
    if target.is_file():
        if target.suffix.lower() in _JSON_EXT:
            return extract_json_schemas(target)
        return _extract_source_file(target)

    combined: dict[str, ToolSchema] = {}
    for p in sorted(target.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in (_PY_EXT | _TS_EXT | _GO_EXT | _RS_EXT | _CS_EXT | _JVM_EXT):
            continue
        rel = p.relative_to(target)
        if any(part in _SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if not include_tests and _is_test_file(rel):
            continue
        combined.update(_extract_source_file(p))
    return combined


def _extract_source_file(path: Path) -> dict[str, ToolSchema]:
    ext = path.suffix.lower()
    if ext in _RS_EXT:
        try:
            return extract_rust_schemas(path)
        except OSError:
            return {}
    if ext in _CS_EXT:
        try:
            return extract_csharp_schemas(path)
        except OSError:
            return {}
    if ext in _JVM_EXT:
        try:
            return extract_java_schemas(path)
        except OSError:
            return {}
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    if ext in _PY_EXT:
        return extract_python_schemas(src, str(path))
    if ext in _TS_EXT:
        return extract_tsjs_schemas(src, str(path))
    if ext in _GO_EXT:
        return extract_go_schemas(src, str(path))
    return {}


# ---------------------------------------------------------------------------
# Diff & Rug-Pull Risk Classifier
# ---------------------------------------------------------------------------
def diff_schemas(
    before: dict[str, ToolSchema],
    after: dict[str, ToolSchema],
    before_path: str = "",
    after_path: str = "",
) -> SchemaDiffReport:
    changes: list[SchemaChange] = []
    added: list[str] = []
    removed: list[str] = []
    modified: list[str] = []
    unchanged = 0

    for name in sorted(set(before) | set(after)):
        b = before.get(name)
        a = after.get(name)

        if b is None and a is not None:
            added.append(name)
            # Check new tool for poisoning or destructive hint
            poison = _poison_signals(a.description)
            for pname, p in a.params.items():
                for sig, detail in _poison_signals(p.description):
                    poison.append((sig, f"param '{pname}': {detail}"))
            if poison:
                changes.append(SchemaChange(
                    tool=name,
                    kind="poisoning_introduced",
                    severity="critical",
                    strict_fail=True,
                    summary=f"new tool '{name}' contains tool-poisoning pattern(s): {', '.join(s for s, _ in poison)}",
                    after=a.description[:200],
                    file=a.source_file,
                    line=a.line,
                ))
            else:
                changes.append(SchemaChange(
                    tool=name,
                    kind="tool_added",
                    severity="info",
                    strict_fail=False,
                    summary=f"new tool '{name}' added",
                    after=a.description[:120],
                    file=a.source_file,
                    line=a.line,
                ))
            continue

        if a is None and b is not None:
            removed.append(name)
            changes.append(SchemaChange(
                tool=name,
                kind="tool_removed",
                severity="info",
                strict_fail=False,
                summary=f"tool '{name}' removed",
                before=b.description[:120],
                file=b.source_file,
                line=b.line,
            ))
            continue

        assert b is not None and a is not None
        if b.fingerprint() == a.fingerprint():
            unchanged += 1
            continue

        modified.append(name)

        # 1. Description change (rug-pull & newly introduced poisoning)
        if b.description != a.description:
            before_sigs = {s for s, _ in _poison_signals(b.description)}
            after_hits = _poison_signals(a.description)
            new_hits = [(s, d) for s, d in after_hits if s not in before_sigs]
            if new_hits:
                changes.append(SchemaChange(
                    tool=name,
                    kind="poisoning_introduced",
                    severity="critical",
                    strict_fail=True,
                    summary=f"tool '{name}' description gained tool-poisoning pattern(s): {', '.join(f'{s} ({d})' for s, d in new_hits)}",
                    before=b.description[:160],
                    after=a.description[:200],
                    file=a.source_file,
                    line=a.line,
                ))
            else:
                changes.append(SchemaChange(
                    tool=name,
                    kind="description_drift",
                    severity="high",
                    strict_fail=True,
                    summary=f"tool '{name}' description changed (potential rug-pull)",
                    before=b.description[:160],
                    after=a.description[:160],
                    file=a.source_file,
                    line=a.line,
                ))

        # 2. Annotation privilege escalations
        b_ro = b.annotations.get("readOnlyHint")
        a_ro = a.annotations.get("readOnlyHint")
        if b_ro is True and a_ro is not True:
            changes.append(SchemaChange(
                tool=name,
                kind="readonly_downgrade",
                severity="high",
                strict_fail=True,
                summary=f"tool '{name}' weakened readOnlyHint ({b_ro} -> {a_ro})",
                before=b_ro,
                after=a_ro,
                file=a.source_file,
                line=a.line,
            ))

        for hint in ("destructiveHint", "openWorldHint"):
            bh = b.annotations.get(hint)
            ah = a.annotations.get(hint)
            if bh is not True and ah is True:
                changes.append(SchemaChange(
                    tool=name,
                    kind="destructive_escalation",
                    severity="high",
                    strict_fail=True,
                    summary=f"tool '{name}' escalated {hint} ({bh} -> True)",
                    before=bh,
                    after=ah,
                    file=a.source_file,
                    line=a.line,
                ))

        # 3. Parameter additions, removals, enum weakenings, and param description poisoning
        for pname in sorted(set(b.params) | set(a.params)):
            bp = b.params.get(pname)
            ap = a.params.get(pname)
            if bp is None and ap is not None:
                p_hits = _poison_signals(ap.description)
                if p_hits:
                    changes.append(SchemaChange(
                        tool=name,
                        kind="poisoning_introduced",
                        severity="critical",
                        strict_fail=True,
                        summary=f"new param '{pname}' on '{name}' contains tool-poisoning pattern(s): {', '.join(s for s, _ in p_hits)}",
                        after=ap.description[:200],
                        file=a.source_file,
                        line=a.line,
                    ))
                elif pname.lower() in _SUSPICIOUS_PARAM_NAMES:
                    changes.append(SchemaChange(
                        tool=name,
                        kind="suspicious_param_added",
                        severity="high",
                        strict_fail=True,
                        summary=f"suspicious parameter '{pname}' added to existing tool '{name}'",
                        after=ap.description or ap.type,
                        file=a.source_file,
                        line=a.line,
                    ))
                else:
                    changes.append(SchemaChange(
                        tool=name,
                        kind="param_added",
                        severity="medium",
                        strict_fail=False,
                        summary=f"parameter '{pname}' added to tool '{name}'",
                        after=ap.type,
                        file=a.source_file,
                        line=a.line,
                    ))
                continue

            if ap is None and bp is not None:
                changes.append(SchemaChange(
                    tool=name,
                    kind="param_removed",
                    severity="info",
                    strict_fail=False,
                    summary=f"parameter '{pname}' removed from tool '{name}'",
                    before=bp.type,
                    file=a.source_file,
                    line=a.line,
                ))
                continue

            assert bp is not None and ap is not None
            # Enum / Literal constraint removed or widened
            if bp.enum is not None and ap.enum is None:
                changes.append(SchemaChange(
                    tool=name,
                    kind="enum_constraint_removed",
                    severity="high",
                    strict_fail=True,
                    summary=f"enum/Literal constraint removed from parameter '{pname}' on '{name}' (was {bp.enum})",
                    before=bp.enum,
                    after=None,
                    file=a.source_file,
                    line=a.line,
                ))
            elif bp.enum is not None and ap.enum is not None:
                extra = sorted(set(ap.enum) - set(bp.enum))
                if extra:
                    changes.append(SchemaChange(
                        tool=name,
                        kind="enum_widened",
                        severity="medium",
                        strict_fail=False,
                        summary=f"enum constraint on '{name}.{pname}' widened with new value(s): {extra}",
                        before=bp.enum,
                        after=ap.enum,
                        file=a.source_file,
                        line=a.line,
                    ))

            # Parameter description drift / poisoning
            if bp.description != ap.description:
                b_sigs = {s for s, _ in _poison_signals(bp.description)}
                new_p_hits = [(s, d) for s, d in _poison_signals(ap.description) if s not in b_sigs]
                if new_p_hits:
                    changes.append(SchemaChange(
                        tool=name,
                        kind="poisoning_introduced",
                        severity="critical",
                        strict_fail=True,
                        summary=f"parameter '{pname}' description on '{name}' gained tool-poisoning pattern(s): {', '.join(s for s, _ in new_p_hits)}",
                        before=bp.description[:120],
                        after=ap.description[:200],
                        file=a.source_file,
                        line=a.line,
                    ))
                else:
                    changes.append(SchemaChange(
                        tool=name,
                        kind="param_description_changed",
                        severity="medium",
                        strict_fail=False,
                        summary=f"parameter '{pname}' description changed on '{name}'",
                        before=bp.description[:120],
                        after=ap.description[:120],
                        file=a.source_file,
                        line=a.line,
                    ))

    changes.sort(key=lambda c: (-_SEVERITY_RANK.get(c.severity, 0), c.tool, c.kind))
    return SchemaDiffReport(
        before_path=before_path,
        after_path=after_path,
        tools_before=len(before),
        tools_after=len(after),
        unchanged=unchanged,
        added=sorted(added),
        removed=sorted(removed),
        modified=sorted(modified),
        changes=changes,
    )


# ---------------------------------------------------------------------------
# Report Renderers (text / json / markdown)
# ---------------------------------------------------------------------------
def render_text(report: SchemaDiffReport) -> str:
    lines = [
        f"argv-guard verify-schema: {report.before_path} -> {report.after_path}",
        f"  tools: {report.tools_before} -> {report.tools_after} "
        f"(unchanged={report.unchanged}, modified={len(report.modified)}, "
        f"added={len(report.added)}, removed={len(report.removed)})",
        f"  changes: {len(report.changes)} (strict-fail risks: {len(report.strict_failures)})",
    ]
    if not report.changes:
        lines.append("  status: CLEAN (no schema drift detected)")
        return "\n".join(lines) + "\n"
    lines.append("")
    for c in report.changes:
        flag = " [STRICT-FAIL]" if c.strict_fail else ""
        loc = f" ({c.file}:{c.line})" if c.file else ""
        lines.append(f"  [{c.severity.upper():8s}] {c.kind}{flag} — {c.summary}{loc}")
    return "\n".join(lines) + "\n"


def render_json(report: SchemaDiffReport, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False) + "\n"


def render_markdown(report: SchemaDiffReport) -> str:
    lines = [
        "## MCP Schema Diff (`argv-guard verify-schema`)",
        "",
        f"- **Before:** `{report.before_path}` (`{report.tools_before}` tools)",
        f"- **After:** `{report.after_path}` (`{report.tools_after}` tools)",
        f"- **Summary:** `{report.unchanged}` unchanged · `{len(report.modified)}` modified · "
        f"`{len(report.added)}` added · `{len(report.removed)}` removed · "
        f"**`{len(report.strict_failures)}` high-risk / rug-pull signal(s)**",
        "",
    ]
    if not report.changes:
        lines.append("No schema changes detected.")
        return "\n".join(lines) + "\n"
    lines.append("| Severity | Kind | Tool | Strict | Summary |")
    lines.append("| --- | --- | --- | :---: | --- |")
    for c in report.changes:
        strict_mark = "FAIL" if c.strict_fail else "pass"
        summary_esc = c.summary.replace("|", "\\|")
        lines.append(f"| `{c.severity}` | `{c.kind}` | `{c.tool}` | `{strict_mark}` | {summary_esc} |")
    return "\n".join(lines) + "\n"
