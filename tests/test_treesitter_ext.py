"""Tests for v3.2 optional tree-sitter AST extraction layer."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from argvguard import cli
from argvguard.static import csharp_backend, java_backend, rust_backend, treesitter_ext


class _FakeNode:
    """Minimal stand-in for `tree_sitter.Node` to test CST walkers without compiled wheels."""

    def __init__(
        self,
        ntype: str,
        start_byte: int,
        end_byte: int,
        *,
        children: Optional[list["_FakeNode"]] = None,
        fields: Optional[dict[str, "_FakeNode"]] = None,
    ):
        self.type = ntype
        self.start_byte = start_byte
        self.end_byte = end_byte
        self.children = children or []
        self._fields = fields or {}
        self.parent: Optional[_FakeNode] = None
        for ch in self.children:
            ch.parent = self
        for ch in self._fields.values():
            ch.parent = self

    def child_by_field_name(self, name: str) -> Optional["_FakeNode"]:
        return self._fields.get(name)


def _span(src: str, needle: str, start_from: int = 0) -> tuple[int, int]:
    idx = src.index(needle, start_from)
    b_start = len(src[:idx].encode("utf-8"))
    b_end = len(src[: idx + len(needle)].encode("utf-8"))
    return b_start, b_end


def test_parser_mode_control_and_zero_dep_fallback(tmp_path: Path):
    prev = treesitter_ext.get_parser_mode()
    try:
        treesitter_ext.set_parser_mode("regex")
        assert treesitter_ext.get_parser_mode() == "regex"
        assert treesitter_ext.should_use_treesitter("rust") is False
        assert treesitter_ext.extract_ast_functions("rust", "fn a() {}", "fn a() {}") is None

        # Zero-dependency fallback still scans Rust cleanly
        rs = tmp_path / "server.rs"
        rs.write_text(
            '#[tool(description = "git diff")]\n'
            'async fn git_diff(branch: String) {\n'
            '    std::process::Command::new("git").arg("diff").arg(branch).output().unwrap();\n'
            '}\n',
            encoding="utf-8",
        )
        res = rust_backend.scan_file(rs)
        assert res.error is None
        assert len(res.candidates) == 1
        assert res.candidates[0].tool.is_mcp_tool is True

        # CLI --parser flag works cleanly
        rc = cli.main(["scan", str(rs), "--parser", "regex", "--format", "json"])
        assert rc == 0
    finally:
        treesitter_ext.set_parser_mode(prev)


def test_rust_cst_walker_utf8_and_attributes():
    raw_src = (
        "// Комментарий UTF-8 для проверки смещений\n"
        "#[rmcp::tool(description = \"Run git diff\")]\n"
        "pub async fn git_diff(branch: String) {\n"
        "    std::process::Command::new(\"git\").arg(\"diff\").arg(branch).output().unwrap();\n"
        "}\n"
    )
    clean_src = rust_backend._strip_comments_preserve_lines(raw_src)

    attr_s, attr_e = _span(raw_src, '#[rmcp::tool(description = "Run git diff")]')
    fn_s, fn_e = _span(raw_src, "pub async fn git_diff(branch: String) {\n    std::process::Command::new(\"git\").arg(\"diff\").arg(branch).output().unwrap();\n}")
    name_s, name_e = _span(raw_src, "git_diff")
    params_s, params_e = _span(raw_src, "(branch: String)")
    body_s, body_e = _span(raw_src, "{\n    std::process::Command::new(\"git\").arg(\"diff\").arg(branch).output().unwrap();\n}")

    attr_node = _FakeNode("attribute_item", attr_s, attr_e)
    fn_node = _FakeNode(
        "function_item",
        fn_s,
        fn_e,
        fields={
            "name": _FakeNode("identifier", name_s, name_e),
            "parameters": _FakeNode("parameters", params_s, params_e),
            "body": _FakeNode("block", body_s, body_e),
        },
    )
    root = _FakeNode("source_file", 0, len(raw_src.encode("utf-8")), children=[attr_node, fn_node])

    ast_fns = treesitter_ext.extract_ast_functions_from_tree("rust", root, raw_src, clean_src)
    assert len(ast_fns) == 1
    af = ast_fns[0]
    assert af.name == "git_diff"
    assert af.line == 3
    assert af.params_raw == "branch: String"
    assert af.attrs == ['#[rmcp::tool(description = "Run git diff")]']
    assert 'Command::new("git")' in af.body


def test_csharp_cst_walker_end_to_end_via_backend(tmp_path: Path, monkeypatch):
    raw_src = (
        "public class GitTools {\n"
        "    [McpServerTool]\n"
        "    public string GitDiff(string branch) {\n"
        "        Process.Start(\"git\", $\"diff {branch}\");\n"
        "        return \"ok\";\n"
        "    }\n"
        "}\n"
    )
    clean_src = csharp_backend._strip_comments_preserve_lines(raw_src)

    cls_s, cls_e = _span(raw_src, raw_src.strip())
    cname_s, cname_e = _span(raw_src, "GitTools")
    attr_s, attr_e = _span(raw_src, "[McpServerTool]")
    m_s, m_e = _span(raw_src, "[McpServerTool]\n    public string GitDiff(string branch) {\n        Process.Start(\"git\", $\"diff {branch}\");\n        return \"ok\";\n    }")
    mn_s, mn_e = _span(raw_src, "GitDiff")
    mp_s, mp_e = _span(raw_src, "(string branch)")
    mb_s, mb_e = _span(raw_src, "{\n        Process.Start(\"git\", $\"diff {branch}\");\n        return \"ok\";\n    }")

    m_node = _FakeNode(
        "method_declaration",
        m_s,
        m_e,
        children=[_FakeNode("attribute_list", attr_s, attr_e)],
        fields={
            "name": _FakeNode("identifier", mn_s, mn_e),
            "parameters": _FakeNode("parameter_list", mp_s, mp_e),
            "body": _FakeNode("block", mb_s, mb_e),
        },
    )
    cls_node = _FakeNode(
        "class_declaration",
        cls_s,
        cls_e,
        children=[m_node],
        fields={"name": _FakeNode("identifier", cname_s, cname_e)},
    )
    root = _FakeNode("compilation_unit", 0, len(raw_src.encode("utf-8")), children=[cls_node])

    monkeypatch.setattr(
        treesitter_ext,
        "extract_ast_functions",
        lambda lang, r, c, mode=None: treesitter_ext.extract_ast_functions_from_tree(lang, root, r, c) if lang == "csharp" else None,
    )

    cs_file = tmp_path / "GitTools.cs"
    cs_file.write_text(raw_src, encoding="utf-8")
    res = csharp_backend.scan_file(cs_file)
    assert res.error is None
    assert len(res.candidates) == 1
    assert res.candidates[0].tool.name == "GitDiff"
    assert res.candidates[0].tool.is_mcp_tool is True


def test_java_cst_walker_end_to_end_via_backend(tmp_path: Path, monkeypatch):
    raw_src = (
        "public class GitService {\n"
        "    @Tool(description = \"Diff branch\")\n"
        "    public void gitDiff(String branch) throws Exception {\n"
        "        new ProcessBuilder(\"git\", \"diff\", branch).start();\n"
        "    }\n"
        "}\n"
    )
    clean_src = java_backend._strip_comments_preserve_lines(raw_src)

    cls_s, cls_e = _span(raw_src, raw_src.strip())
    cname_s, cname_e = _span(raw_src, "GitService")
    ann_s, ann_e = _span(raw_src, '@Tool(description = "Diff branch")')
    m_s, m_e = _span(raw_src, '@Tool(description = "Diff branch")\n    public void gitDiff(String branch) throws Exception {\n        new ProcessBuilder("git", "diff", branch).start();\n    }')
    mn_s, mn_e = _span(raw_src, "gitDiff")
    mp_s, mp_e = _span(raw_src, "(String branch)")
    mb_s, mb_e = _span(raw_src, '{\n        new ProcessBuilder("git", "diff", branch).start();\n    }')

    mods = _FakeNode("modifiers", ann_s, ann_e, children=[_FakeNode("annotation", ann_s, ann_e)])
    m_node = _FakeNode(
        "method_declaration",
        m_s,
        m_e,
        children=[mods],
        fields={
            "name": _FakeNode("identifier", mn_s, mn_e),
            "parameters": _FakeNode("formal_parameters", mp_s, mp_e),
            "body": _FakeNode("block", mb_s, mb_e),
        },
    )
    cls_node = _FakeNode(
        "class_declaration",
        cls_s,
        cls_e,
        children=[m_node],
        fields={"name": _FakeNode("identifier", cname_s, cname_e)},
    )
    root = _FakeNode("program", 0, len(raw_src.encode("utf-8")), children=[cls_node])

    monkeypatch.setattr(
        treesitter_ext,
        "extract_ast_functions",
        lambda lang, r, c, mode=None: treesitter_ext.extract_ast_functions_from_tree(lang, root, r, c) if lang == "java" else None,
    )

    java_file = tmp_path / "GitService.java"
    java_file.write_text(raw_src, encoding="utf-8")
    res = java_backend.scan_file(java_file)
    assert res.error is None
    assert len(res.candidates) == 1
    assert res.candidates[0].tool.name == "gitDiff"
    assert res.candidates[0].tool.is_mcp_tool is True
