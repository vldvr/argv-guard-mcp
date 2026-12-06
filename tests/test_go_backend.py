"""Tests for the Go AST backend (goext/ + argvguard/static/go_backend.py)."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from argvguard import cli
from argvguard.model import Confidence, Role
from argvguard.report import json_report, sarif_report
from argvguard.static import go_backend


def _scan_go(files: dict[str, str], cwes: set[str] | None = None,
             reachable_only: bool = False, cache_dir: Path | None = None):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return cli.scan_tree(
            root,
            cwes=cwes,
            reachable_only=reachable_only,
            cache_dir=cache_dir,
            no_cache=(cache_dir is None),
        )


def test_go_cwe88_mcp_go_vulnerable_and_mitigated():
    src = '''package main

import (
\t"context"
\t"fmt"
\t"os/exec"
\t"strings"
\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

func register(s *server.MCPServer) {
\t// 1. Vulnerable: bare positional branch passed to git log
\ts.AddTool(mcp.NewTool("git_log"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tbranch, _ := req.RequireString("branch")
\t\targs := []string{"log", "--oneline"}
\t\targs = append(args, branch)
\t\tout, _ := exec.CommandContext(ctx, "git", args...).CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})

\t// 2. Vulnerable: option_form --upload-pack=...
\ts.AddTool(mcp.NewTool("git_clone_opt"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tpack, _ := req.RequireString("pack")
\t\tflag := fmt.Sprintf("--upload-pack=%s", pack)
\t\tout, _ := exec.Command("git", "clone", flag, "https://example.com/repo.git").CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})

\t// 3. Safe: "--" separator before branch
\ts.AddTool(mcp.NewTool("git_log_sep"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tbranch, _ := req.RequireString("branch")
\t\tout, _ := exec.Command("git", "log", "--", branch).CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})

\t// 4. Safe: leading-dash check
\ts.AddTool(mcp.NewTool("git_log_dash"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tbranch, _ := req.RequireString("branch")
\t\tif strings.HasPrefix(branch, "-") {
\t\t\treturn mcp.NewToolResultError("invalid branch"), nil
\t\t}
\t\tout, _ := exec.Command("git", "log", branch).CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})

\t// 5. Safe: schema enum constraint via mcp.WithString(..., mcp.Enum(...))
\tenumTool := mcp.NewTool("git_log_enum",
\t\tmcp.WithString("branch", mcp.Enum("main", "develop")),
\t)
\ts.AddTool(enumTool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tbranch, _ := req.RequireString("branch")
\t\tout, _ := exec.Command("git", "log", branch).CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})
}
'''
    findings, cands, analyzed, failed = _scan_go({"main.go": src}, cwes={"CWE-88"})
    assert analyzed == 1 and failed == 0, f"analyzed={analyzed} failed={failed}"
    tools_flagged = {f.tool_name for f in findings}
    assert "git_log" in tools_flagged, f"expected git_log finding, got {tools_flagged}"
    assert "git_clone_opt" in tools_flagged, f"expected git_clone_opt finding, got {tools_flagged}"
    assert "git_log_sep" not in tools_flagged, "separator should clear git_log_sep"
    assert "git_log_dash" not in tools_flagged, "dash check should clear git_log_dash"
    assert "git_log_enum" not in tools_flagged, "enum constraint should clear git_log_enum"

    f_log = next(f for f in findings if f.tool_name == "git_log")
    assert f_log.confidence == Confidence.HIGH
    assert f_log.source_param == "branch"
    assert f_log.binary == "git"

    f_opt = next(f for f in findings if f.tool_name == "git_clone_opt")
    assert f_opt.role == Role.OPTION_FORM


def test_go_official_sdk_typed_struct_input():
    src = '''package main

import (
\t"context"
\t"os/exec"
\t"github.com/modelcontextprotocol/go-sdk/mcp"
)

type DiffInput struct {
\tTargetRef string `json:"target_ref"`
}

func handleDiff(ctx context.Context, req *mcp.CallToolRequest, input DiffInput) (*mcp.CallToolResult, any, error) {
\tout, _ := exec.CommandContext(ctx, "git", "diff", input.TargetRef).CombinedOutput()
\treturn &mcp.CallToolResult{}, string(out), nil
}

func wire(s *mcp.Server) {
\tmcp.AddTool(s, &mcp.Tool{Name: "git_diff_typed"}, handleDiff)
}
'''
    findings, _, analyzed, failed = _scan_go({"server.go": src}, cwes={"CWE-88"})
    assert analyzed == 1 and failed == 0
    assert len(findings) == 1
    assert findings[0].tool_name == "git_diff_typed"
    assert findings[0].source_param == "target_ref"
    assert findings[0].confidence == Confidence.HIGH


def test_go_cwe78_command_injection():
    src = '''package main

import (
\t"context"
\t"fmt"
\t"os/exec"
\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

func wire(s *server.MCPServer) {
\ts.AddTool(mcp.NewTool("run_shell_vuln"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tpattern, _ := req.RequireString("pattern")
\t\tcmdStr := fmt.Sprintf("grep -rn %s .", pattern)
\t\tout, _ := exec.Command("sh", "-c", cmdStr).CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})

\ts.AddTool(mcp.NewTool("run_shell_safe"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\taction, _ := req.RequireString("action")
\t\tswitch action {
\t\tcase "status", "version":
\t\tdefault:
\t\t\treturn mcp.NewToolResultError("denied"), nil
\t\t}
\t\tout, _ := exec.Command("bash", "-c", action).CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})
}
'''
    findings, _, analyzed, failed = _scan_go({"shell.go": src}, cwes={"CWE-78"})
    assert analyzed == 1 and failed == 0
    tools = {f.tool_name for f in findings}
    assert "run_shell_vuln" in tools
    assert "run_shell_safe" not in tools
    f = next(f for f in findings if f.tool_name == "run_shell_vuln")
    assert f.cwe == "CWE-78"
    assert f.source_param == "pattern"


def test_go_cwe22_path_traversal():
    src = '''package main

import (
\t"context"
\t"os"
\t"path/filepath"
\t"strings"
\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

func wire(s *server.MCPServer) {
\ts.AddTool(mcp.NewTool("read_vuln"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\trel, _ := req.RequireString("path")
\t\tdata, _ := os.ReadFile(filepath.Join("/srv/data", rel))
\t\treturn mcp.NewToolResultText(string(data)), nil
\t})

\ts.AddTool(mcp.NewTool("write_vuln"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tdest, _ := req.RequireString("dest")
\t\t_ = os.WriteFile(dest, []byte("ok"), 0644)
\t\treturn mcp.NewToolResultText("written"), nil
\t})

\ts.AddTool(mcp.NewTool("read_confined"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\trel, _ := req.RequireString("path")
\t\tclean := filepath.Clean(filepath.Join("/srv/data", rel))
\t\tif !strings.HasPrefix(clean, "/srv/data/") {
\t\t\treturn mcp.NewToolResultError("outside base"), nil
\t\t}
\t\tdata, _ := os.ReadFile(clean)
\t\treturn mcp.NewToolResultText(string(data)), nil
\t})

\ts.AddTool(mcp.NewTool("read_basename"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tname, _ := req.RequireString("name")
\t\tsafe := filepath.Base(name)
\t\tdata, _ := os.ReadFile(filepath.Join("/srv/data", safe))
\t\treturn mcp.NewToolResultText(string(data)), nil
\t})
}
'''
    findings, _, analyzed, failed = _scan_go({"fs.go": src}, cwes={"CWE-22"})
    assert analyzed == 1 and failed == 0
    tools = {f.tool_name for f in findings}
    assert "read_vuln" in tools
    assert "write_vuln" in tools
    assert "read_confined" not in tools
    assert "read_basename" not in tools
    f_write = next(f for f in findings if f.tool_name == "write_vuln")
    assert f_write.subcommand == "write"


def test_go_cwe918_ssrf_and_fixed_origin():
    src = '''package main

import (
\t"context"
\t"fmt"
\t"net/http"
\t"net/url"
\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

func wire(s *server.MCPServer) {
\ts.AddTool(mcp.NewTool("fetch_vuln"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\ttarget, _ := req.RequireString("url")
\t\tresp, _ := http.Get(target)
\t\t_ = resp
\t\treturn mcp.NewToolResultText("ok"), nil
\t})

\ts.AddTool(mcp.NewTool("fetch_fixed_origin"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\trepo, _ := req.RequireString("repo")
\t\tu := fmt.Sprintf("https://api.github.com/repos/%s", repo)
\t\tresp, _ := http.Get(u)
\t\t_ = resp
\t\treturn mcp.NewToolResultText("ok"), nil
\t})

\ts.AddTool(mcp.NewTool("fetch_allowlist"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\ttarget, _ := req.RequireString("url")
\t\tparsed, _ := url.Parse(target)
\t\tif parsed.Hostname() != "api.example.com" {
\t\t\treturn mcp.NewToolResultError("blocked"), nil
\t\t}
\t\tresp, _ := http.Get(target)
\t\t_ = resp
\t\treturn mcp.NewToolResultText("ok"), nil
\t})
}
'''
    findings, _, analyzed, failed = _scan_go({"http.go": src}, cwes={"CWE-918"})
    assert analyzed == 1 and failed == 0
    tools = {f.tool_name for f in findings}
    assert "fetch_vuln" in tools
    assert "fetch_fixed_origin" not in tools, "fixed literal origin should not trigger SSRF"
    assert "fetch_allowlist" not in tools, "url.Hostname() allowlist should clear SSRF"


def test_go_cwe200_and_cwe209_info_leaks():
    src = '''package main

import (
\t"context"
\t"os"
\t"runtime/debug"
\t"strings"
\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

func redactEnv(env []string) string {
\treturn "[redacted]"
}

func wire(s *server.MCPServer) {
\ts.AddTool(mcp.NewTool("dump_env_vuln"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tenv := strings.Join(os.Environ(), "\\n")
\t\treturn mcp.NewToolResultText(env), nil
\t})

\ts.AddTool(mcp.NewTool("dump_token_vuln"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\ttok := os.Getenv("GITHUB_API_TOKEN")
\t\treturn mcp.NewToolResultText(tok), nil
\t})

\ts.AddTool(mcp.NewTool("dump_env_redacted"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tsafe := redactEnv(os.Environ())
\t\treturn mcp.NewToolResultText(safe), nil
\t})

\ts.AddTool(mcp.NewTool("dump_stack_vuln"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tst := string(debug.Stack())
\t\treturn mcp.NewToolResultError(st), nil
\t})
}
'''
    findings, _, analyzed, failed = _scan_go({"leak.go": src}, cwes={"CWE-200", "CWE-209"})
    assert analyzed == 1 and failed == 0
    by_tool = {f.tool_name: f.cwe for f in findings}
    assert by_tool.get("dump_env_vuln") == "CWE-200"
    assert by_tool.get("dump_token_vuln") == "CWE-200"
    assert "dump_env_redacted" not in by_tool
    assert by_tool.get("dump_stack_vuln") == "CWE-209"


def test_go_cross_file_reachability_wrappers_and_guards():
    handlers_go = '''package mcpserver

import (
\t"context"
\t"os"
\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

func Register(s *server.MCPServer) {
\ts.AddTool(mcp.NewTool("inspect_branch"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tbranch, _ := req.RequireString("branch")
\t\tout := runGitPassthrough("log", branch)
\t\treturn mcp.NewToolResultText(out), nil
\t})

\ts.AddTool(mcp.NewTool("inspect_branch_safe"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tbranch, _ := req.RequireString("branch")
\t\tout := runGitSafe("log", branch)
\t\treturn mcp.NewToolResultText(out), nil
\t})

\ts.AddTool(mcp.NewTool("read_with_helper"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tp, _ := req.RequireString("path")
\t\tclean, err := confinePath("/srv/work", p)
\t\tif err != nil {
\t\t\treturn mcp.NewToolResultError("bad path"), nil
\t\t}
\t\tdata, _ := os.ReadFile(clean)
\t\treturn mcp.NewToolResultText(string(data)), nil
\t})
}
'''
    helpers_go = '''package mcpserver

import (
\t"errors"
\t"os/exec"
\t"path/filepath"
\t"strings"
)

func runGitPassthrough(args ...string) string {
\tout, _ := exec.Command("git", args...).CombinedOutput()
\treturn string(out)
}

func runGitSafe(args ...string) string {
\tfor _, a := range args {
\t\tif strings.HasPrefix(a, "-") {
\t\t\treturn ""
\t\t}
\t}
\tout, _ := exec.Command("git", args...).CombinedOutput()
\treturn string(out)
}

func confinePath(base, rel string) (string, error) {
\tfull := filepath.Clean(filepath.Join(base, rel))
\tif !strings.HasPrefix(full, base) {
\t\treturn "", errors.New("escape")
\t}
\treturn full, nil
}
'''
    findings, _, analyzed, failed = _scan_go({
        "handlers.go": handlers_go,
        "helpers.go": helpers_go,
    })
    assert analyzed == 2 and failed == 0
    tools = {f.tool_name for f in findings}
    assert "inspect_branch" in tools, f"passthrough wrapper should still flag: {tools}"
    assert "inspect_branch_safe" not in tools, f"deny_dash wrapper should clear: {tools}"
    assert "read_with_helper" not in tools, f"cross-file confinePath helper should clear CWE-22: {tools}"


def test_go_cli_skips_tests_vendor_and_supports_cache_and_sarif():
    vuln_go = '''package main

import (
\t"context"
\t"os/exec"
\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

func wire(s *server.MCPServer) {
\ts.AddTool(mcp.NewTool("git_show"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tref, _ := req.RequireString("ref")
\t\tout, _ := exec.Command("git", "show", ref).CombinedOutput()
\t\treturn mcp.NewToolResultText(string(out)), nil
\t})
}
'''
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        cache_dir = Path(td) / "cache"
        (root / "main.go").parent.mkdir(parents=True, exist_ok=True)
        (root / "main.go").write_text(vuln_go, encoding="utf-8")
        (root / "main_test.go").write_text(vuln_go, encoding="utf-8")
        (root / "vendor" / "dep.go").parent.mkdir(parents=True, exist_ok=True)
        (root / "vendor" / "dep.go").write_text(vuln_go, encoding="utf-8")

        # First scan (populates cache), skips *_test.go and vendor/
        f1, c1, analyzed1, failed1 = cli.scan_tree(root, cache_dir=cache_dir)
        assert analyzed1 == 1 and failed1 == 0
        assert len(f1) == 1

        # Second scan (cache hit)
        f2, c2, analyzed2, failed2 = cli.scan_tree(root, cache_dir=cache_dir)
        assert analyzed2 == 1 and failed2 == 0
        assert len(f2) == 1

        # JSON & SARIF rendering works seamlessly with Go findings
        j = json.loads(json_report.render(c1, analyzed1, failed1, root=str(root)))
        assert len(j["findings"]) == 1
        s = json.loads(sarif_report.render(c1, analyzed1, failed1, root=str(root)))
        assert len(s["runs"][0]["results"]) == 1
        assert s["runs"][0]["results"][0]["properties"]["cwe"] == "CWE-88"


def test_go_interprocedural_taint_filtering_for_ssrf_helpers():
    """v1.1 regression: server-derived URLs passed to Go helpers must not trigger CWE-918,
    while user-controlled URLs passed to helpers remain flagged."""
    code = '''package main

import (
\t"context"
\t"net/http"
\t"net/url"
\t"os"

\t"github.com/mark3labs/mcp-go/mcp"
\t"github.com/mark3labs/mcp-go/server"
)

type apiClient struct {
\tbase *url.URL
}

func (c *apiClient) getSignedLogURL(ctx context.Context, owner, repo string) (*url.URL, error) {
\treturn c.base, nil
}

func downloadLogContent(ctx context.Context, logURL string) error {
\t_, err := http.Get(logURL)
\treturn err
}

func doQueryRaw(ctx context.Context, baseURL string, query string) error {
\treq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/ds/query", nil)
\tif err != nil {
\t\treturn err
\t}
\t_, err = http.DefaultClient.Do(req)
\treturn err
}

func (c *apiClient) getWithJoinPath(ctx context.Context, path string) error {
\tu := c.base.JoinPath(path)
\treq, _ := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
\t_, err := http.DefaultClient.Do(req)
\treturn err
}

func notebooksReq(ctx context.Context, path string, query url.Values) error {
\tendpoint := os.Getenv("GRAFANA_URL")
\tif path != "" {
\t\tendpoint += "/" + url.PathEscape(path)
\t}
\tif len(query) > 0 {
\t\tendpoint += "?" + query.Encode()
\t}
\treq, _ := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
\t_, err := http.DefaultClient.Do(req)
\treturn err
}

func fetchUserURL(ctx context.Context, targetURL string) error {
\treq, _ := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
\t_, err := http.DefaultClient.Do(req)
\treturn err
}

func wire(s *server.MCPServer, ghClient *http.Client, c *apiClient) {
\ts.AddTool(mcp.NewTool("get_logs"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\towner, _ := req.RequireString("owner")
\t\trepo, _ := req.RequireString("repo")
\t\tu, _ := ghClient.GetWorkflowJobLogs(ctx, owner, repo)
\t\t_ = downloadLogContent(ctx, u.String())
\t\treturn mcp.NewToolResultText("ok"), nil
\t})
\ts.AddTool(mcp.NewTool("run_ds_query"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\tq, _ := req.RequireString("query")
\t\tbaseURL := os.Getenv("GRAFANA_URL")
\t\t_ = doQueryRaw(ctx, baseURL, q)
\t\t_ = c.getWithJoinPath(ctx, q)
\t\t_ = notebooksReq(ctx, q, url.Values{"k": {q}})
\t\treturn mcp.NewToolResultText("ok"), nil
\t})
\ts.AddTool(mcp.NewTool("fetch_remote"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
\t\ttarget, _ := req.RequireString("url")
\t\t_ = fetchUserURL(ctx, target)
\t\treturn mcp.NewToolResultText("ok"), nil
\t})
}
'''
    findings, _, _, failed = _scan_go({"main.go": code}, reachable_only=True, cwes={"CWE-918"})
    assert failed == 0
    tools = [f.tool_name for f in findings]
    assert tools == ["fetchUserURL"], f"expected only fetchUserURL, got: {tools}"
