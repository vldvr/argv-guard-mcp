"""Reference after-fix fixture for VF-2026-003 (CWE-22 mitigated via is_relative_to + filter='data')."""
from pathlib import Path
import tarfile


class _MCP:
    def tool(self):
        return lambda fn: fn


mcp = _MCP()
BASE_DIR = Path("/srv/workspace").resolve()


@mcp.tool()
def read_workspace_file(rel_path: str) -> str:
    target = (BASE_DIR / rel_path).resolve()
    if not target.is_relative_to(BASE_DIR):
        raise ValueError("path escapes workspace")
    return target.read_text(encoding="utf-8")


@mcp.tool()
def extract_bundle(archive_path: str) -> str:
    src = (BASE_DIR / archive_path).resolve()
    if not src.is_relative_to(BASE_DIR):
        raise ValueError("archive escapes workspace")
    with tarfile.open(src, "r:*") as tf:
        tf.extractall(BASE_DIR / "unpacked", filter="data")
    return "ok"
