"""Optional tree-sitter AST extraction layer for Rust, C#/.NET, and Java/Kotlin.

Installed via `pip install 'argv-guard[treesitter]'`. When not installed (the
default zero-dependency install), every entry point returns `None` cleanly so
the built-in stdlib regex/token backends remain the fallback with zero errors.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import importlib
import os
from typing import Any, Optional

PARSER_MODES: tuple[str, ...] = ("auto", "regex", "treesitter")

_GRAMMAR_MODULES: dict[str, tuple[str, str]] = {
    "rust": ("tree_sitter_rust", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
    "java": ("tree_sitter_java", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
}

_parser_mode: str = os.environ.get("ARGV_GUARD_PARSER", "auto").strip().lower() or "auto"
if _parser_mode not in PARSER_MODES:
    _parser_mode = "auto"

_LOADED_PARSERS: dict[str, Any] = {}


@dataclass
class AstFunction:
    """Normalized function/method record extracted from a tree-sitter CST."""
    name: str
    line: int
    sig_start: int
    params_raw: str
    body: str
    body_offset: int
    attrs: list[str] = field(default_factory=list)
    attr_start: int = 0
    class_name: str = ""


def get_parser_mode() -> str:
    return _parser_mode


def set_parser_mode(mode: str) -> None:
    global _parser_mode
    m = mode.strip().lower()
    if m not in PARSER_MODES:
        raise ValueError(f"unsupported parser mode '{mode}'; expected one of {', '.join(PARSER_MODES)}")
    _parser_mode = m


def _load_parser(lang: str) -> Any:
    """Return a cached `tree_sitter.Parser` for `lang`, or None if unavailable."""
    if lang in _LOADED_PARSERS:
        return _LOADED_PARSERS[lang]
    spec = _GRAMMAR_MODULES.get(lang)
    if spec is None:
        _LOADED_PARSERS[lang] = None
        return None
    mod_name, fn_name = spec
    try:
        ts = importlib.import_module("tree_sitter")
        gram = importlib.import_module(mod_name)
        lang_fn = getattr(gram, fn_name, None)
        if lang_fn is None:
            _LOADED_PARSERS[lang] = None
            return None
        language = ts.Language(lang_fn())
        parser = ts.Parser(language)
        _LOADED_PARSERS[lang] = parser
        return parser
    except Exception:
        _LOADED_PARSERS[lang] = None
        return None


def is_available(lang: str) -> bool:
    """Return True if `tree-sitter` and the grammar for `lang` are importable."""
    return _load_parser(lang) is not None


def available_languages() -> dict[str, bool]:
    """Return availability map for all optional tree-sitter languages."""
    return {lang: is_available(lang) for lang in _GRAMMAR_MODULES}


def should_use_treesitter(lang: str, mode: Optional[str] = None) -> bool:
    """Decide whether to run tree-sitter extraction for `lang`."""
    eff = (mode or _parser_mode).strip().lower()
    if eff == "regex":
        return False
    return is_available(lang)


# ---------------------------------------------------------------------------
# UTF-8 byte offset -> Python str char offset mapping
# ---------------------------------------------------------------------------
def _build_byte_to_char_map(src: str) -> list[int]:
    """Map UTF-8 byte indices (0..len(bytes)) to Python str char indices."""
    raw = src.encode("utf-8")
    if len(raw) == len(src):
        # Fast path: pure ASCII
        return []
    b2c = [0] * (len(raw) + 1)
    b_idx = 0
    for c_idx, ch in enumerate(src):
        n_bytes = len(ch.encode("utf-8"))
        for k in range(n_bytes):
            b2c[b_idx + k] = c_idx
        b_idx += n_bytes
    b2c[len(raw)] = len(src)
    return b2c


def _b2c(b2c_map: list[int], byte_off: int, max_len: int) -> int:
    if not b2c_map:
        return min(max(byte_off, 0), max_len)
    if byte_off <= 0:
        return 0
    if byte_off >= len(b2c_map):
        return max_len
    return b2c_map[byte_off]


def _slice_node(node: Any, src: str, b2c_map: list[int]) -> str:
    s = _b2c(b2c_map, node.start_byte, len(src))
    e = _b2c(b2c_map, node.end_byte, len(src))
    return src[s:e]


def _line_of_offset(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def _strip_outer_delims(text: str, open_ch: str, close_ch: str) -> tuple[str, int]:
    """Strip outer matching delimiters (e.g. `(...)` or `{...}`), returning `(inner, delta)`."""
    if len(text) >= 2 and text[0] == open_ch and text[-1] == close_ch:
        return text[1:-1], 1
    return text, 0


def _enclosing_type_name(node: Any, raw_src: str, b2c_map: list[int], type_kinds: set[str]) -> str:
    cur = getattr(node, "parent", None)
    while cur is not None:
        if cur.type in type_kinds:
            name_node = cur.child_by_field_name("name")
            if name_node is None and cur.type == "impl_item":
                name_node = cur.child_by_field_name("type")
            if name_node is not None:
                return _slice_node(name_node, raw_src, b2c_map).strip()
            for ch in getattr(cur, "children", ()):
                if ch.type in ("identifier", "simple_identifier", "type_identifier"):
                    return _slice_node(ch, raw_src, b2c_map).strip()
        cur = getattr(cur, "parent", None)
    return ""


# ---------------------------------------------------------------------------
# Language-specific CST walkers
# ---------------------------------------------------------------------------
def _walk_rust(root: Any, raw_src: str, clean_src: str, b2c_map: list[int]) -> list[AstFunction]:
    out: list[AstFunction] = []
    n_len = len(clean_src)

    def _visit(node: Any) -> None:
        children = list(getattr(node, "children", ()))
        for idx, ch in enumerate(children):
            if ch.type == "function_item":
                name_node = ch.child_by_field_name("name")
                params_node = ch.child_by_field_name("parameters")
                body_node = ch.child_by_field_name("body")
                if name_node is not None and params_node is not None and body_node is not None:
                    fn_name = _slice_node(name_node, raw_src, b2c_map).strip()
                    sig_start = _b2c(b2c_map, ch.start_byte, n_len)
                    p_raw, _ = _strip_outer_delims(_slice_node(params_node, clean_src, b2c_map).strip(), "(", ")")
                    b_start = _b2c(b2c_map, body_node.start_byte, n_len)
                    b_end = _b2c(b2c_map, body_node.end_byte, n_len)
                    b_text, b_delta = _strip_outer_delims(clean_src[b_start:b_end], "{", "}")

                    # Collect contiguous preceding attribute_item siblings
                    attrs: list[str] = []
                    attr_start = sig_start
                    j = idx - 1
                    while j >= 0:
                        prev = children[j]
                        if prev.type == "attribute_item":
                            attrs.append(_slice_node(prev, raw_src, b2c_map).strip())
                            attr_start = _b2c(b2c_map, prev.start_byte, n_len)
                            j -= 1
                        elif prev.type in ("line_comment", "block_comment"):
                            j -= 1
                        else:
                            break
                    attrs.reverse()

                    out.append(AstFunction(
                        name=fn_name,
                        line=_line_of_offset(clean_src, sig_start),
                        sig_start=sig_start,
                        params_raw=p_raw,
                        body=b_text,
                        body_offset=b_start + b_delta,
                        attrs=attrs,
                        attr_start=attr_start,
                        class_name=_enclosing_type_name(ch, raw_src, b2c_map, {"impl_item", "trait_item"}),
                    ))
            _visit(ch)

    _visit(root)
    return out


def _walk_csharp(root: Any, raw_src: str, clean_src: str, b2c_map: list[int]) -> list[AstFunction]:
    out: list[AstFunction] = []
    n_len = len(clean_src)

    def _visit(node: Any) -> None:
        if node.type in ("method_declaration", "local_function_statement"):
            name_node = node.child_by_field_name("name")
            params_node = node.child_by_field_name("parameters")
            body_node = node.child_by_field_name("body")
            if body_node is None:
                for ch in getattr(node, "children", ()):
                    if ch.type == "arrow_expression_clause":
                        body_node = ch
                        break
            if name_node is not None and params_node is not None and body_node is not None:
                fn_name = _slice_node(name_node, raw_src, b2c_map).strip()
                sig_start = _b2c(b2c_map, node.start_byte, n_len)
                name_start = _b2c(b2c_map, name_node.start_byte, n_len)
                p_raw, _ = _strip_outer_delims(_slice_node(params_node, clean_src, b2c_map).strip(), "(", ")")

                b_start = _b2c(b2c_map, body_node.start_byte, n_len)
                b_end = _b2c(b2c_map, body_node.end_byte, n_len)
                raw_body = clean_src[b_start:b_end]
                if body_node.type == "arrow_expression_clause":
                    stripped = raw_body.lstrip()
                    lead = len(raw_body) - len(stripped)
                    if stripped.startswith("=>"):
                        b_text = stripped[2:].rstrip("; \t\r\n")
                        b_delta = lead + 2
                    else:
                        b_text = stripped.rstrip("; \t\r\n")
                        b_delta = lead
                else:
                    b_text, b_delta = _strip_outer_delims(raw_body, "{", "}")

                attrs: list[str] = []
                attr_start = sig_start
                for ch in getattr(node, "children", ()):
                    if ch.type == "attribute_list":
                        if not attrs:
                            attr_start = _b2c(b2c_map, ch.start_byte, n_len)
                        attrs.append(_slice_node(ch, clean_src, b2c_map).strip())

                out.append(AstFunction(
                    name=fn_name,
                    line=_line_of_offset(clean_src, name_start),
                    sig_start=sig_start,
                    params_raw=p_raw,
                    body=b_text,
                    body_offset=b_start + b_delta,
                    attrs=attrs,
                    attr_start=attr_start,
                    class_name=_enclosing_type_name(
                        node, raw_src, b2c_map,
                        {"class_declaration", "struct_declaration", "record_declaration", "interface_declaration"},
                    ),
                ))

        for ch in getattr(node, "children", ()):
            _visit(ch)

    _visit(root)
    return out


def _walk_java(root: Any, raw_src: str, clean_src: str, b2c_map: list[int]) -> list[AstFunction]:
    out: list[AstFunction] = []
    n_len = len(clean_src)

    def _visit(node: Any) -> None:
        if node.type == "method_declaration":
            name_node = node.child_by_field_name("name")
            params_node = node.child_by_field_name("parameters")
            body_node = node.child_by_field_name("body")
            if name_node is not None and params_node is not None and body_node is not None:
                fn_name = _slice_node(name_node, raw_src, b2c_map).strip()
                sig_start = _b2c(b2c_map, node.start_byte, n_len)
                name_start = _b2c(b2c_map, name_node.start_byte, n_len)
                p_raw, _ = _strip_outer_delims(_slice_node(params_node, clean_src, b2c_map).strip(), "(", ")")
                b_start = _b2c(b2c_map, body_node.start_byte, n_len)
                b_end = _b2c(b2c_map, body_node.end_byte, n_len)
                b_text, b_delta = _strip_outer_delims(clean_src[b_start:b_end], "{", "}")

                attrs: list[str] = []
                attr_start = sig_start
                for ch in getattr(node, "children", ()):
                    if ch.type == "modifiers":
                        for mch in getattr(ch, "children", ()):
                            if mch.type in ("marker_annotation", "annotation"):
                                if not attrs:
                                    attr_start = _b2c(b2c_map, mch.start_byte, n_len)
                                attrs.append(_slice_node(mch, clean_src, b2c_map).strip())

                out.append(AstFunction(
                    name=fn_name,
                    line=_line_of_offset(clean_src, name_start),
                    sig_start=sig_start,
                    params_raw=p_raw,
                    body=b_text,
                    body_offset=b_start + b_delta,
                    attrs=attrs,
                    attr_start=attr_start,
                    class_name=_enclosing_type_name(
                        node, raw_src, b2c_map,
                        {"class_declaration", "interface_declaration", "record_declaration", "enum_declaration"},
                    ),
                ))

        for ch in getattr(node, "children", ()):
            _visit(ch)

    _visit(root)
    return out


def _walk_kotlin(root: Any, raw_src: str, clean_src: str, b2c_map: list[int]) -> list[AstFunction]:
    out: list[AstFunction] = []
    n_len = len(clean_src)

    def _visit(node: Any) -> None:
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            params_node = None
            body_node = None
            attrs: list[str] = []
            sig_start = _b2c(b2c_map, node.start_byte, n_len)
            attr_start = sig_start

            for ch in getattr(node, "children", ()):
                if name_node is None and ch.type in ("simple_identifier", "identifier"):
                    name_node = ch
                elif ch.type == "function_value_parameters":
                    params_node = ch
                elif ch.type == "function_body":
                    body_node = ch
                elif ch.type == "modifiers":
                    for mch in getattr(ch, "children", ()):
                        if mch.type == "annotation":
                            if not attrs:
                                attr_start = _b2c(b2c_map, mch.start_byte, n_len)
                            attrs.append(_slice_node(mch, clean_src, b2c_map).strip())

            if name_node is not None and params_node is not None and body_node is not None:
                fn_name = _slice_node(name_node, raw_src, b2c_map).strip()
                name_start = _b2c(b2c_map, name_node.start_byte, n_len)
                p_raw, _ = _strip_outer_delims(_slice_node(params_node, clean_src, b2c_map).strip(), "(", ")")
                b_start = _b2c(b2c_map, body_node.start_byte, n_len)
                b_end = _b2c(b2c_map, body_node.end_byte, n_len)
                raw_body = clean_src[b_start:b_end]
                stripped = raw_body.lstrip()
                lead = len(raw_body) - len(stripped)
                if stripped.startswith("{"):
                    b_text, inner_d = _strip_outer_delims(stripped.rstrip(), "{", "}")
                    b_delta = lead + inner_d
                elif stripped.startswith("="):
                    b_text = stripped[1:]
                    b_delta = lead + 1
                else:
                    b_text = stripped
                    b_delta = lead

                out.append(AstFunction(
                    name=fn_name,
                    line=_line_of_offset(clean_src, name_start),
                    sig_start=sig_start,
                    params_raw=p_raw,
                    body=b_text,
                    body_offset=b_start + b_delta,
                    attrs=attrs,
                    attr_start=attr_start,
                    class_name=_enclosing_type_name(
                        node, raw_src, b2c_map,
                        {"class_declaration", "object_declaration"},
                    ),
                ))

        for ch in getattr(node, "children", ()):
            _visit(ch)

    _visit(root)
    return out


_WALKERS = {
    "rust": _walk_rust,
    "csharp": _walk_csharp,
    "java": _walk_java,
    "kotlin": _walk_kotlin,
}


def extract_ast_functions_from_tree(
    lang: str,
    root_node: Any,
    raw_src: str,
    clean_src: str,
) -> list[AstFunction]:
    """Walk a pre-parsed tree-sitter root node into normalized `AstFunction` records."""
    walker = _WALKERS.get(lang)
    if walker is None:
        return []
    b2c_map = _build_byte_to_char_map(raw_src)
    return walker(root_node, raw_src, clean_src, b2c_map)


def extract_ast_functions(
    lang: str,
    raw_src: str,
    clean_src: str,
    *,
    mode: Optional[str] = None,
) -> Optional[list[AstFunction]]:
    """Parse `raw_src` with tree-sitter for `lang` if enabled and installed.

    Returns `None` when tree-sitter is disabled or unavailable (caller falls
    back to the built-in zero-dependency regex/token extractor).
    """
    if not should_use_treesitter(lang, mode=mode):
        return None
    parser = _load_parser(lang)
    if parser is None:
        return None
    try:
        tree = parser.parse(raw_src.encode("utf-8"))
        if tree is None or tree.root_node is None:
            return None
        return extract_ast_functions_from_tree(lang, tree.root_node, raw_src, clean_src)
    except Exception:
        return None
