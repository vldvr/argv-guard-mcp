package main

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

var (
	goAuthRe        = regexp.MustCompile(`\b(ConstantTimeCompare|VerifyToken|ValidateToken|AuthMiddleware|RequireAuth|BasicAuth|jwt\.Parse|oauth2)\b`)
	goOriginGuardRe = regexp.MustCompile(`\b(AllowedOrigins|AllowedHosts|CheckOrigin|ValidateOrigin|allowedOrigins|allowedHosts)\b`)
	goMcpHttpRe     = regexp.MustCompile(`\b(NewSSEServer|NewStreamableHTTPServer|NewStreamableHTTPHandler|StreamableHTTPServer|SSEServer)\b`)
)

func isWildcardGoAddr(addr string) bool {
	s := strings.TrimSpace(addr)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, ":") {
		// Go ":8080" binds to all interfaces (0.0.0.0 / ::)
		return true
	}
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "0.0.0.0:") || strings.HasPrefix(low, "[::]:") || low == "0.0.0.0" || low == "::"
}

func makeGoTransportCandidate(cwe, role, funcName string, funcLine int, sinkKind, subcmd, paramLabel, srcSnippet, filePath string, line int, mitigs []MitigationJSON) CandidateJSON {
	bin := "http_transport"
	p := paramLabel
	sub := subcmd
	if funcName == "" {
		funcName = "<package>"
	}
	if funcLine <= 0 {
		funcLine = line
	}
	if mitigs == nil {
		mitigs = []MitigationJSON{}
	}
	return CandidateJSON{
		Tool: ToolJSON{
			Name:          funcName,
			Params:        []string{},
			IsMCPTool:     false,
			File:          filePath,
			Line:          funcLine,
			ToolReachable: true,
			ReachGrade:    "resolved",
			ReachChain:    []string{funcName},
		},
		Site: ExecSiteJSON{
			Kind:          sinkKind,
			Binary:        &bin,
			BinaryDynamic: false,
			Argv: []ArgvElemJSON{
				{Index: 0, IsLiteral: true, LiteralValue: &bin, Role: "unknown", Src: sinkKind},
				{Index: 1, IsLiteral: false, Tainted: true, SourceParam: &p, Role: role, Src: srcSnippet},
			},
			File: filePath,
			Line: line,
		},
		Subcommand:        &sub,
		Mitigations:       mitigs,
		ConstrainedParams: []string{},
		CWE:               cwe,
	}
}

func analyzeFileTransport(pf *ParsedFile) []CandidateJSON {
	if pf == nil || pf.AST == nil {
		return nil
	}
	src := string(pf.Src)
	hasMcpHttp := goMcpHttpRe.MatchString(src)
	hasAuth := goAuthRe.MatchString(src)
	hasOriginGuard := goOriginGuardRe.MatchString(src) ||
		strings.Contains(src, `Header.Get("Origin")`) && (strings.Contains(src, "StatusForbidden") || strings.Contains(src, "StatusUnauthorized") || strings.Contains(src, "http.Error"))
	hasCredsHeader := strings.Contains(strings.ToLower(src), `"access-control-allow-credentials"`) && strings.Contains(strings.ToLower(src), `"true"`)

	var out []CandidateJSON
	seen := map[string]bool{}
	emitOnce := func(c CandidateJSON) {
		sub := ""
		if c.Subcommand != nil {
			sub = *c.Subcommand
		}
		k := c.CWE + ":" + string(rune(c.Site.Line)) + ":" + sub
		if !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}

	// Collect simple string vars for addr bindings
	addrVars := map[string]string{}
	ast.Inspect(pf.AST, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for i := 0; i < len(as.Lhs) && i < len(as.Rhs); i++ {
				if id, ok := as.Lhs[i].(*ast.Ident); ok {
					if lit, ok := stringLiteral(as.Rhs[i]); ok {
						addrVars[id.Name] = lit
					}
				}
			}
		}
		return true
	})

	resolveAddr := func(expr ast.Expr) (string, bool) {
		if lit, ok := stringLiteral(expr); ok {
			return lit, true
		}
		if id, ok := expr.(*ast.Ident); ok {
			if v, ok := addrVars[id.Name]; ok {
				return v, true
			}
		}
		return "", false
	}

	inspectScope := func(funcName string, funcLine int, body ast.Node) {
		ast.Inspect(body, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			line := pf.Fset.Position(n.Pos()).Line

			// 1. http.Server{Addr: ":8080"} or "0.0.0.0:8080"
			if cl, ok := n.(*ast.CompositeLit); ok && hasMcpHttp {
				if sel, ok := cl.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Server" {
					for _, elt := range cl.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Addr" {
							if addr, ok := resolveAddr(kv.Value); ok && isWildcardGoAddr(addr) {
								var mitigs []MitigationJSON
								if hasAuth {
									mitigs = []MitigationJSON{{Kind: "auth_middleware", Detail: "auth check present"}}
								}
								emitOnce(makeGoTransportCandidate(
									"CWE-306", "transport_bind", funcName, funcLine,
									"http.Server", "wildcard_host_bind", "Addr",
									exprSource(pf, cl), pf.Path, line, mitigs,
								))
							}
						}
					}
				}
			}

			// 2. Call expressions
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, isSel := call.Fun.(*ast.SelectorExpr)
			if !isSel {
				return true
			}
			method := sel.Sel.Name

			// 2a. ListenAndServe(":8080", ...) / Start(":8080") in MCP HTTP server
			if hasMcpHttp && (method == "ListenAndServe" || method == "Start") && len(call.Args) >= 1 {
				if addr, ok := resolveAddr(call.Args[0]); ok && isWildcardGoAddr(addr) {
					var mitigs []MitigationJSON
					if hasAuth {
						mitigs = []MitigationJSON{{Kind: "auth_middleware", Detail: "auth check present"}}
					}
					emitOnce(makeGoTransportCandidate(
						"CWE-306", "transport_bind", funcName, funcLine,
						exprSource(pf, call.Fun), "wildcard_host_bind", "addr",
						exprSource(pf, call), pf.Path, line, mitigs,
					))
				}
			}

			// 2b. MCP SSE / StreamableHTTP server creation without Origin/Host check (CWE-346)
			if method == "NewSSEServer" || method == "NewStreamableHTTPServer" || method == "NewStreamableHTTPHandler" {
				var mitigs []MitigationJSON
				if hasOriginGuard {
					mitigs = []MitigationJSON{{Kind: "origin_validation", Detail: "Origin/Host validation present"}}
				}
				emitOnce(makeGoTransportCandidate(
					"CWE-346", "origin_policy", funcName, funcLine,
					method, "missing_origin_check", "transport",
					exprSource(pf, call), pf.Path, line, mitigs,
				))
			}

			// 2c. Header().Set("Access-Control-Allow-Origin", "*" | r.Header.Get("Origin")) (CWE-942)
			if (method == "Set" || method == "Add") && len(call.Args) >= 2 {
				if hdr, ok := stringLiteral(call.Args[0]); ok && strings.EqualFold(hdr, "Access-Control-Allow-Origin") {
					if val, ok := stringLiteral(call.Args[1]); ok && val == "*" {
						if hasCredsHeader || hasMcpHttp {
							subcmd := "cors_wildcard_mcp"
							if hasCredsHeader {
								subcmd = "cors_wildcard_credentials"
							}
							emitOnce(makeGoTransportCandidate(
								"CWE-942", "cors_policy", funcName, funcLine,
								"Header.Set", subcmd, "Access-Control-Allow-Origin",
								exprSource(pf, call), pf.Path, line, nil,
							))
						}
					} else {
						valSrc := exprSource(pf, call.Args[1])
						if strings.Contains(valSrc, `Header.Get("Origin")`) && !hasOriginGuard {
							emitOnce(makeGoTransportCandidate(
								"CWE-942", "cors_policy", funcName, funcLine,
								"Header.Set", "cors_origin_reflection", "Access-Control-Allow-Origin",
								exprSource(pf, call), pf.Path, line, nil,
							))
						}
					}
				}
			}

			return true
		})
	}

	for _, decl := range pf.AST.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		fnName := fd.Name.Name
		fnLine := pf.Fset.Position(fd.Pos()).Line
		inspectScope(fnName, fnLine, fd.Body)

		// Check weak Bearer prefix-only check inside function
		startOff := pf.Fset.Position(fd.Body.Pos()).Offset
		endOff := pf.Fset.Position(fd.Body.End()).Offset
		fnSrc := ""
		if startOff >= 0 && endOff <= len(pf.Src) && startOff < endOff {
			fnSrc = string(pf.Src[startOff:endOff])
		}
		if strings.Contains(fnSrc, `HasPrefix`) && strings.Contains(fnSrc, `"Bearer "`) && !goAuthRe.MatchString(fnSrc) {
			hasCompare := false
			bearerLine := fnLine
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "HasPrefix" && len(call.Args) >= 2 {
						if lit, ok := stringLiteral(call.Args[1]); ok && strings.EqualFold(lit, "Bearer ") {
							bearerLine = pf.Fset.Position(call.Pos()).Line
						}
					}
				}
				if bin, ok := n.(*ast.BinaryExpr); ok && (bin.Op == token.EQL || bin.Op == token.NEQ) {
					lLit, lOk := stringLiteral(bin.X)
					rLit, rOk := stringLiteral(bin.Y)
					if !((lOk && lLit == "") || (rOk && rLit == "")) {
						hasCompare = true
					}
				}
				return true
			})
			if !hasCompare {
				emitOnce(makeGoTransportCandidate(
					"CWE-306", "transport_bind", fnName, fnLine,
					"bearer_auth_check", "weak_bearer_check", "authorization",
					`strings.HasPrefix(..., "Bearer ")`, pf.Path, bearerLine, nil,
				))
			}
		}
	}

	return out
}
