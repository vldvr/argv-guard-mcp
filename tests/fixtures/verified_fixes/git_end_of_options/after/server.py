"""Reference after-fix fixture for VF-2026-002 (CWE-88 mitigated via --end-of-options)."""
import subprocess


class _MCP:
    def tool(self):
        return lambda fn: fn


mcp = _MCP()


@mcp.tool()
def git_clone_repo(repo_url: str) -> str:
    res = subprocess.run(["git", "clone", "--end-of-options", repo_url], capture_output=True, text=True)
    return res.stdout
