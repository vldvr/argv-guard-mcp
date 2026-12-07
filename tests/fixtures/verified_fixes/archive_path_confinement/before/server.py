"""Reference before-fix fixture for VF-2026-003 (CWE-22 path traversal + Zip Slip)."""
import os
import tarfile


class _MCP:
    def tool(self):
        return lambda fn: fn


mcp = _MCP()


@mcp.tool()
def read_workspace_file(rel_path: str) -> str:
    with open(os.path.join("/srv/workspace", rel_path), encoding="utf-8") as fh:
        return fh.read()


@mcp.tool()
def extract_bundle(archive_path: str) -> str:
    with tarfile.open(archive_path, "r:*") as tf:
        tf.extractall("/srv/workspace/unpacked")
    return "ok"
