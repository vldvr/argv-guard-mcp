package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func registerV31Regression(s *server.MCPServer, db *sql.DB) {
	// --- Vulnerable tools (TP) ---

	s.AddTool(mcp.NewTool("go_vuln_arg_inj"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		branch, _ := req.RequireString("branch")
		out, _ := exec.CommandContext(ctx, "git", "log", branch).CombinedOutput()
		return mcp.NewToolResultText(string(out)), nil
	})

	s.AddTool(mcp.NewTool("go_vuln_shell"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		cmdStr, _ := req.RequireString("cmd")
		out, _ := exec.CommandContext(ctx, "sh", "-c", "echo "+cmdStr).CombinedOutput()
		return mcp.NewToolResultText(string(out)), nil
	})

	s.AddTool(mcp.NewTool("go_vuln_path"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		p, _ := req.RequireString("path")
		data, _ := os.ReadFile(p)
		return mcp.NewToolResultText(string(data)), nil
	})

	s.AddTool(mcp.NewTool("go_vuln_ssrf"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		target, _ := req.RequireString("url")
		resp, err := http.Get(target)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		defer resp.Body.Close()
		return mcp.NewToolResultText(resp.Status), nil
	})

	s.AddTool(mcp.NewTool("go_vuln_sql"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := req.RequireString("user")
		q := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", user)
		rows, err := db.QueryContext(ctx, q)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		defer rows.Close()
		return mcp.NewToolResultText("ok"), nil
	})

	// --- Safe control tools (Quiet) ---

	s.AddTool(mcp.NewTool("go_safe_arg_inj"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		branch, _ := req.RequireString("branch")
		if strings.HasPrefix(branch, "-") {
			return mcp.NewToolResultError("invalid branch"), nil
		}
		out, _ := exec.CommandContext(ctx, "git", "log", "--", branch).CombinedOutput()
		return mcp.NewToolResultText(string(out)), nil
	})

	s.AddTool(mcp.NewTool("go_safe_shell"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		msg, _ := req.RequireString("msg")
		out, _ := exec.CommandContext(ctx, "printf", "%s", msg).CombinedOutput()
		return mcp.NewToolResultText(string(out)), nil
	})

	s.AddTool(mcp.NewTool("go_safe_path"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		p, _ := req.RequireString("path")
		base := "/srv/workspace"
		cleaned := filepath.Clean(filepath.Join(base, p))
		if !strings.HasPrefix(cleaned, base+string(os.PathSeparator)) {
			return mcp.NewToolResultError("outside workspace"), nil
		}
		data, _ := os.ReadFile(cleaned)
		return mcp.NewToolResultText(string(data)), nil
	})

	s.AddTool(mcp.NewTool("go_safe_ssrf"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		slug, _ := req.RequireString("slug")
		resp, err := http.Get("https://api.example.com/v1/items/" + slug)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		defer resp.Body.Close()
		return mcp.NewToolResultText(resp.Status), nil
	})

	s.AddTool(mcp.NewTool("go_safe_sql"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := req.RequireString("user")
		rows, err := db.QueryContext(ctx, "SELECT id FROM users WHERE name = $1", user)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		defer rows.Close()
		return mcp.NewToolResultText("ok"), nil
	})
}
