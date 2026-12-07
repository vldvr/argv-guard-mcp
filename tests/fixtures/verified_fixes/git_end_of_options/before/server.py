"""Reference before-fix fixture for VF-2026-002 (CWE-88 git clone argument injection)."""
import subprocess


class _MCP:
    def tool(self):
        return lambda fn: fn


mcp = _MCP()


@mcp.tool()
def git_clone_repo(repo_url: str) -> str:
    res = subprocess.run(["git", "clone", repo_url], capture_output=True, text=True)
    return res.stdout
