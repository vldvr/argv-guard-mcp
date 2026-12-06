package main

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

type argToken struct {
	IsLiteral    bool
	LiteralValue string
	Tainted      bool
	SourceParam  string
	Role         string // "positional" | "option_form" | "option_value" | ""
	Src          string
}

type funcAnalyzer struct {
	idx           *PackageIndex
	fu            *FuncUnit
	pf            *ParsedFile
	taint         map[string]string     // local var -> source param name
	secretTaint   map[string]string     // local var -> secret source description
	errStackTaint map[string]string     // local var -> error/stack source description
	mcpReqVars    map[string]bool       // vars holding mcp.CallToolRequest
	mcpArgsMaps   map[string]bool       // vars holding req.GetArguments() / req.Params.Arguments
	typedInputs   map[string]string     // varName -> struct type name (for typed MCP input structs)
	slices        map[string][]argToken // local slice var -> tracked elements
	optionFormSrc map[string]string     // local var -> flag-form source (e.g. `"--upload-pack=" + pack`)
	urlFixedOrig  map[string]bool       // local var built with fixed literal origin (not SSRF-host-tainted)
	dynamicSQL    map[string]string     // local var -> "sql" | "cypher" if dynamically interpolated
	httpReqURL    map[string]ast.Expr   // local *http.Request var -> url arg expression
	httpClientRed map[string]string     // local *http.Client var -> "safe" | "permissive" CheckRedirect policy
	pathCleaned   map[string]string     // cleaned/abs var -> source param
	urlParsed     map[string]string     // parsed *url.URL var -> source param
	mitigations   []MitigationJSON
	candidates    []CandidateJSON
	discoveredP   map[string]bool // params discovered via req.RequireString / GetString / struct fields
	taintOnly     bool            // true during interprocedural taint propagation pass
}

var (
	sensitiveEnvRe  = regexp.MustCompile(`(?i)(SECRET|TOKEN|KEY|PASS|PWD|CREDENTIAL|AUTH|PRIVATE|JWT|COOKIE|DSN|CONN)`)
	sensitivePathRe = regexp.MustCompile(`(?i)(\.env$|\.ssh/|id_rsa|id_ed25519|/etc/shadow|credentials|\.aws/|\.netrc)`)
	fixedOriginRe   = regexp.MustCompile(`^https?://[A-Za-z0-9._:-]+(/|\?|$)`)
	strictRegexRe   = regexp.MustCompile(`^\^\[[^\]]+\][\+\*]\$$`)
	goSQLKeywordRe  = regexp.MustCompile(`(?i)\b(SELECT|INSERT\s+INTO|UPDATE\s+\w|DELETE\s+FROM|CREATE\s+(TABLE|VIEW|INDEX)|DROP\s+(TABLE|VIEW|INDEX)|ALTER\s+TABLE|COPY\s+|ATTACH\s+|PRAGMA\s+|TRUNCATE\s+)\b`)
	goCypherKwRe    = regexp.MustCompile(`(?i)\b(MATCH\s*\(|OPTIONAL\s+MATCH|MERGE\s*\(|CREATE\s*\(|DETACH\s+DELETE|RETURN\s+)\b`)
)

var fsReadSinks = map[string]bool{
	"ReadFile": true,
	"Open":     true,
	"ReadDir":  true,
	"Stat":     true,
	"Lstat":    true,
	"Walk":     true,
	"WalkDir":  true,
}

var fsWriteSinks = map[string]bool{
	"WriteFile": true,
	"Create":    true,
	"OpenFile":  true,
	"Remove":    true,
	"RemoveAll": true,
	"Mkdir":     true,
	"MkdirAll":  true,
	"Rename":    true,
	"Chmod":     true,
}

var shellBinaries = map[string]string{
	"sh":         "-c",
	"/bin/sh":    "-c",
	"bash":       "-c",
	"/bin/bash":  "-c",
	"zsh":        "-c",
	"/bin/zsh":   "-c",
	"dash":       "-c",
	"ash":        "-c",
	"ksh":        "-c",
	"cmd":        "/c",
	"cmd.exe":    "/c",
	"powershell": "-command",
	"pwsh":       "-command",
}

var nonTaintedParamTypes = map[string]bool{
	"Context":        true,
	"Config":         true,
	"Client":         true,
	"Logger":         true,
	"Server":         true,
	"MCPServer":      true,
	"ResponseWriter": true,
	"DB":             true,
	"Pool":           true,
}

func newFuncAnalyzer(idx *PackageIndex, fu *FuncUnit, taintOnly bool) *funcAnalyzer {
	fa := &funcAnalyzer{
		idx:           idx,
		fu:            fu,
		pf:            fu.File,
		taint:         map[string]string{},
		secretTaint:   map[string]string{},
		errStackTaint: map[string]string{},
		mcpReqVars:    map[string]bool{},
		mcpArgsMaps:   map[string]bool{},
		typedInputs:   map[string]string{},
		slices:        map[string][]argToken{},
		optionFormSrc: map[string]string{},
		urlFixedOrig:  map[string]bool{},
		dynamicSQL:    map[string]string{},
		httpReqURL:    map[string]ast.Expr{},
		httpClientRed: map[string]string{},
		pathCleaned:   map[string]string{},
		urlParsed:     map[string]string{},
		discoveredP:   map[string]bool{},
		taintOnly:     taintOnly,
	}

	taintedSet, hasInterproc := idx.ReachableTaintedParams[fu.Key]
	nonFixedSet := idx.ReachableNonFixedURLParams[fu.Key]

	// Initialize parameters
	for i, p := range fu.Params {
		pt := fu.ParamTypes[p]
		if nonTaintedParamTypes[pt] || p == "ctx" {
			continue
		}
		if pt == "CallToolRequest" || pt == "CallToolParams" || pt == "CallToolParamsFor" {
			fa.mcpReqVars[p] = true
			continue
		}
		if _, isStruct := idx.Structs[pt]; isStruct {
			fa.typedInputs[p] = pt
			continue
		}
		// For helpers reachable from MCP tools, only taint parameters that actually
		// receive tainted arguments from a reachable caller.
		if !fu.IsMCPTool && hasInterproc {
			if !taintedSet[i] {
				continue
			}
			fa.taint[p] = p
			fa.discoveredP[p] = true
			if !nonFixedSet[i] {
				fa.urlFixedOrig[p] = true
			}
			continue
		}
		// Standalone/unreached helper: generic parameter is tainted by itself
		fa.taint[p] = p
		fa.discoveredP[p] = true
	}

	return fa
}

func analyzeFunction(idx *PackageIndex, fu *FuncUnit) []CandidateJSON {
	if fu.Body == nil || fu.File == nil {
		return nil
	}
	fa := newFuncAnalyzer(idx, fu, false)
	fa.walkBlock(fu.Body)
	return fa.candidates
}

func (fa *funcAnalyzer) lineOf(node ast.Node) int {
	if node == nil {
		return fa.fu.Line
	}
	return fa.pf.Fset.Position(node.Pos()).Line
}

func (fa *funcAnalyzer) addMitigation(kind, detail, param string, line int) {
	var pPtr *string
	if param != "" {
		p := param
		pPtr = &p
	}
	l := line
	fa.mitigations = append(fa.mitigations, MitigationJSON{
		Kind:   kind,
		Detail: detail,
		Param:  pPtr,
		Line:   &l,
	})
}

func (fa *funcAnalyzer) mitigationsBefore(sinkLine int) []MitigationJSON {
	out := make([]MitigationJSON, 0, len(fa.mitigations))
	for _, m := range fa.mitigations {
		if m.Line == nil || *m.Line <= sinkLine {
			out = append(out, m)
		}
	}
	return out
}

func (fa *funcAnalyzer) buildToolJSON() ToolJSON {
	params := make([]string, 0, len(fa.discoveredP))
	for p := range fa.discoveredP {
		params = append(params, p)
	}
	if len(params) == 0 {
		params = append(params, fa.fu.Params...)
	}
	reach := fa.idx.Reach[fa.fu.Key]
	chain := reach.Chain
	if chain == nil {
		chain = []string{}
	}
	return ToolJSON{
		Name:          fa.fu.DisplayName,
		Params:        params,
		IsMCPTool:     fa.fu.IsMCPTool,
		File:          fa.pf.Path,
		Line:          fa.fu.Line,
		ToolReachable: reach.Reachable || fa.fu.IsMCPTool,
		ReachGrade:    reach.Grade,
		ReachChain:    chain,
	}
}

func (fa *funcAnalyzer) constrainedList() []string {
	out := make([]string, 0, len(fa.fu.ConstrainedParams))
	for p := range fa.fu.ConstrainedParams {
		out = append(out, p)
	}
	return out
}

func (fa *funcAnalyzer) walkBlock(block *ast.BlockStmt) {
	if block == nil {
		return
	}
	for _, stmt := range block.List {
		fa.walkStmt(stmt)
	}
}

func (fa *funcAnalyzer) walkStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		fa.handleAssign(s)
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for i, name := range vs.Names {
						if i < len(vs.Values) {
							fa.bindVar(name.Name, vs.Values[i], fa.lineOf(s))
						}
					}
				}
			}
		}
	case *ast.ExprStmt:
		fa.inspectExprForSinks(s.X)
	case *ast.IfStmt:
		if s.Init != nil {
			fa.walkStmt(s.Init)
		}
		fa.checkGuardCondition(s.Cond, fa.lineOf(s))
		fa.inspectExprForSinks(s.Cond)
		fa.walkBlock(s.Body)
		if s.Else != nil {
			fa.walkStmt(s.Else)
		}
	case *ast.SwitchStmt:
		if s.Init != nil {
			fa.walkStmt(s.Init)
		}
		fa.checkSwitchAllowlist(s)
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					for _, st := range clause.Body {
						fa.walkStmt(st)
					}
				}
			}
		}
	case *ast.ForStmt:
		if s.Init != nil {
			fa.walkStmt(s.Init)
		}
		fa.walkBlock(s.Body)
	case *ast.RangeStmt:
		fa.walkBlock(s.Body)
	case *ast.BlockStmt:
		fa.walkBlock(s)
	case *ast.ReturnStmt:
		for _, r := range s.Results {
			fa.inspectExprForSinks(r)
			fa.checkInfoLeakExpr(r, fa.lineOf(s), "return")
		}
	case *ast.DeferStmt:
		fa.inspectExprForSinks(s.Call)
	case *ast.GoStmt:
		fa.inspectExprForSinks(s.Call)
	}
}

func (fa *funcAnalyzer) handleAssign(s *ast.AssignStmt) {
	line := fa.lineOf(s)
	// Appending a path or query suffix (`endpoint += "/" + ...` or `endpoint += "?" + ...`)
	// to an untainted base URL preserves the server-controlled origin.
	if s.Tok == token.ADD_ASSIGN && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
		fa.inspectExprForSinks(s.Rhs[0])
		if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
			_, alreadyTainted := fa.taint[id.Name]
			if (!alreadyTainted || fa.urlFixedOrig[id.Name]) && isPathOrQuerySuffix(s.Rhs[0]) {
				fa.urlFixedOrig[id.Name] = true
			}
			fa.bindVar(id.Name, s.Rhs[0], line)
		}
		return
	}
	// Multi-return: e.g. v, err := req.RequireString("branch") or u, err := url.Parse(rawURL)
	if len(s.Rhs) == 1 && len(s.Lhs) >= 1 {
		rhs := s.Rhs[0]
		fa.inspectExprForSinks(rhs)
		if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
			fa.bindVar(id.Name, rhs, line)
		}
		return
	}
	for i := 0; i < len(s.Lhs) && i < len(s.Rhs); i++ {
		fa.inspectExprForSinks(s.Rhs[i])
		if id, ok := s.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
			fa.bindVar(id.Name, s.Rhs[i], line)
		}
	}
}

func isPathOrQuerySuffix(expr ast.Expr) bool {
	if lit, ok := stringLiteral(expr); ok {
		return strings.HasPrefix(lit, "/") || strings.HasPrefix(lit, "?") || strings.HasPrefix(lit, "&")
	}
	if bin, ok := expr.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
		return isPathOrQuerySuffix(bin.X)
	}
	return false
}

func (fa *funcAnalyzer) bindVar(name string, expr ast.Expr, line int) {
	// 1. Check for req.GetArguments() / req.Params.Arguments
	if fa.isMCPArgsMapExpr(expr) {
		fa.mcpArgsMaps[name] = true
		return
	}

	// 2. Check for slice literal []string{...} or append(slice, ...)
	if toks, ok := fa.extractSliceTokens(expr); ok {
		fa.slices[name] = toks
		// Also propagate taint if any element is tainted
		for _, tok := range toks {
			if tok.Tainted && tok.SourceParam != "" {
				fa.taint[name] = tok.SourceParam
				break
			}
		}
		return
	}

	// 3. Check for filepath.Base / path.Base -> path_basename mitigation
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "filepath" || id.Name == "path") && sel.Sel.Name == "Base" && len(call.Args) == 1 {
				if p, ok := fa.exprTaint(call.Args[0]); ok {
					fa.addMitigation("path_basename", "filepath.Base("+p+")", p, line)
					fa.taint[name] = p
					return
				}
			}
			// filepath.Clean / Abs / EvalSymlinks -> track pathCleaned for later prefix/Rel check
			if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "filepath" || id.Name == "path") &&
				(sel.Sel.Name == "Clean" || sel.Sel.Name == "Abs" || sel.Sel.Name == "EvalSymlinks") && len(call.Args) >= 1 {
				if p, ok := fa.exprTaint(call.Args[0]); ok {
					fa.pathCleaned[name] = p
					fa.taint[name] = p
					return
				}
			}
			// url.Parse(rawURL) -> track urlParsed for later host check
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "url" && sel.Sel.Name == "Parse" && len(call.Args) == 1 {
				if p, ok := fa.exprTaint(call.Args[0]); ok {
					fa.urlParsed[name] = p
					fa.taint[name] = p
					return
				}
			}
		}
		// Check package-local guard helper call returning (cleanedVal, err)
		fa.checkGuardHelperCall(call, line)
	}

	// 4. Secret / Error stack taint
	if sec, ok := fa.exprSecretTaint(expr); ok {
		fa.secretTaint[name] = sec
	}
	if est, ok := fa.exprErrStackTaint(expr); ok {
		fa.errStackTaint[name] = est
	}

	// 5. Fixed-origin URL, dynamic SQL/Cypher, http.Request/Client & option-form tracking
	if fa.isFixedOriginURL(expr) {
		fa.urlFixedOrig[name] = true
	}
	if qkind := fa.classifyDynamicQuery(expr); qkind != "" {
		fa.dynamicSQL[name] = qkind
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" {
				if sel.Sel.Name == "NewRequest" && len(call.Args) >= 2 {
					fa.httpReqURL[name] = call.Args[1]
				} else if sel.Sel.Name == "NewRequestWithContext" && len(call.Args) >= 3 {
					fa.httpReqURL[name] = call.Args[2]
				}
			}
		}
	}
	if pol := fa.classifyHTTPClientRedirect(expr); pol != "" {
		fa.httpClientRed[name] = pol
	}
	if head, ok := fa.optionFormHead(expr); ok {
		fa.optionFormSrc[name] = head
	}

	// 6. Regular param taint
	if p, ok := fa.exprTaint(expr); ok {
		fa.taint[name] = p
		fa.discoveredP[p] = true
	}
}

func (fa *funcAnalyzer) isMCPArgsMapExpr(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "GetArguments" {
			if id, ok := sel.X.(*ast.Ident); ok && fa.mcpReqVars[id.Name] {
				return true
			}
		}
	case *ast.SelectorExpr:
		if e.Sel.Name == "Arguments" {
			if inner, ok := e.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Params" {
				if id, ok := inner.X.(*ast.Ident); ok && fa.mcpReqVars[id.Name] {
					return true
				}
			}
		}
	case *ast.TypeAssertExpr:
		return fa.isMCPArgsMapExpr(e.X)
	}
	return false
}

func (fa *funcAnalyzer) exprTaint(expr ast.Expr) (string, bool) {
	if expr == nil {
		return "", false
	}
	switch e := expr.(type) {
	case *ast.Ident:
		if p, ok := fa.taint[e.Name]; ok {
			return p, true
		}
		return "", false

	case *ast.ParenExpr:
		return fa.exprTaint(e.X)

	case *ast.TypeAssertExpr:
		return fa.exprTaint(e.X)

	case *ast.UnaryExpr:
		return fa.exprTaint(e.X)

	case *ast.IndexExpr:
		// args["branch"] where args is req.GetArguments()
		if id, ok := e.X.(*ast.Ident); ok && fa.mcpArgsMaps[id.Name] {
			if key, ok := stringLiteral(e.Index); ok {
				fa.discoveredP[key] = true
				return key, true
			}
		}
		if fa.isMCPArgsMapExpr(e.X) {
			if key, ok := stringLiteral(e.Index); ok {
				fa.discoveredP[key] = true
				return key, true
			}
		}
		return fa.exprTaint(e.X)

	case *ast.SelectorExpr:
		// Typed MCP input struct: input.RepoPath -> "repo_path" (or "RepoPath")
		if id, ok := e.X.(*ast.Ident); ok {
			if stName, isTyped := fa.typedInputs[id.Name]; isTyped {
				pName := e.Sel.Name
				if fields, ok := fa.idx.Structs[stName]; ok {
					if mapped, ok := fields[e.Sel.Name]; ok {
						pName = mapped
					}
				}
				fa.discoveredP[pName] = true
				return pName, true
			}
		}
		return fa.exprTaint(e.X)

	case *ast.BinaryExpr:
		if p, ok := fa.exprTaint(e.X); ok {
			return p, true
		}
		return fa.exprTaint(e.Y)

	case *ast.CallExpr:
		// req.RequireString("branch"), req.GetString("branch", ""), req.GetStringSlice("args", nil)
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && fa.mcpReqVars[id.Name] {
				switch sel.Sel.Name {
				case "RequireString", "GetString", "RequireStringSlice", "GetStringSlice",
					"RequireInt", "GetInt", "RequireFloat", "GetFloat", "RequireBool", "GetBool":
					if len(e.Args) >= 1 {
						if key, ok := stringLiteral(e.Args[0]); ok {
							fa.discoveredP[key] = true
							return key, true
						}
					}
				}
			}
			// External/SDK I/O or RPC calls that take context.Context as their first argument
			// (e.g. client.Actions.GetWorkflowJobLogs(ctx, owner, repo, jobID, 1)) return
			// server-side data rather than transforming user-controlled strings.
			if len(e.Args) >= 1 && fa.isContextArg(e.Args[0]) && !fa.isPackageLocalMethod(sel.Sel.Name) {
				return "", false
			}
			// Redaction helpers clear secret taint, not param taint; filepath.Base keeps param taint
			// fmt.Sprintf / strings.Join / filepath.Join / path.Join / strings.TrimSpace / etc.
			for _, arg := range e.Args {
				if p, ok := fa.exprTaint(arg); ok {
					return p, true
				}
			}
			// Method call on tainted receiver (e.g. strings.Builder or custom type)
			if p, ok := fa.exprTaint(sel.X); ok {
				return p, true
			}
			return "", false
		}
		// Plain function call: propagate taint from args
		for _, arg := range e.Args {
			if p, ok := fa.exprTaint(arg); ok {
				return p, true
			}
		}
		return "", false
	}
	return "", false
}

func (fa *funcAnalyzer) isFixedOriginURL(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return fa.urlFixedOrig[e.Name]
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			if lit, ok := stringLiteral(e.X); ok && fixedOriginRe.MatchString(lit) {
				return true
			}
			// Untainted server-config baseURL/endpoint prefix: e.g. `c.baseURL + path` or `baseURL + "/api/" + id`
			if _, xTainted := fa.exprTaint(e.X); !xTainted {
				lowX := strings.ToLower(exprSource(fa.pf, e.X))
				if strings.Contains(lowX, "baseurl") || strings.Contains(lowX, "base_url") ||
					strings.Contains(lowX, "endpoint") || strings.Contains(lowX, "serverurl") ||
					strings.Contains(lowX, "apiurl") || strings.Contains(lowX, "host") {
					return true
				}
			}
			return fa.isFixedOriginURL(e.X)
		}
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "String" && len(e.Args) == 0 {
				return fa.isFixedOriginURL(sel.X)
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "fmt" && sel.Sel.Name == "Sprintf" && len(e.Args) >= 1 {
				if fmtStr, ok := stringLiteral(e.Args[0]); ok {
					// Check that the prefix before the first '%' already contains a fixed scheme + host + '/'
					idx := strings.IndexByte(fmtStr, '%')
					if idx > 0 {
						prefix := fmtStr[:idx]
						if fixedOriginRe.MatchString(prefix) {
							return true
						}
					}
					// Also handle fmt.Sprintf("%s/api/...", c.baseURL, id) where first format arg is untainted baseURL
					if strings.HasPrefix(fmtStr, "%s/") && len(e.Args) >= 2 {
						if _, firstTainted := fa.exprTaint(e.Args[1]); !firstTainted {
							return true
						}
					}
				}
			}
			if sel.Sel.Name == "JoinPath" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "url" && len(e.Args) >= 1 {
					if lit, ok := stringLiteral(e.Args[0]); ok && fixedOriginRe.MatchString(lit) {
						return true
					}
					if _, firstTainted := fa.exprTaint(e.Args[0]); !firstTainted {
						return true
					}
				} else if _, recvTainted := fa.exprTaint(sel.X); !recvTainted {
					// e.g. c.base.JoinPath(path) where c.base is an untainted *url.URL
					return true
				}
			}
		}
	}
	return false
}

func (fa *funcAnalyzer) isContextArg(expr ast.Expr) bool {
	if id, ok := expr.(*ast.Ident); ok {
		if id.Name == "ctx" {
			return true
		}
		if fa.fu.ParamTypes[id.Name] == "Context" {
			return true
		}
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "context" {
				return true
			}
		}
	}
	return false
}

func (fa *funcAnalyzer) isPackageLocalMethod(name string) bool {
	for _, fu := range fa.idx.Funcs {
		if fu.DisplayName == name {
			return true
		}
	}
	return false
}

func (fa *funcAnalyzer) exprSecretTaint(expr ast.Expr) (string, bool) {
	if expr == nil {
		return "", false
	}
	switch e := expr.(type) {
	case *ast.Ident:
		if s, ok := fa.secretTaint[e.Name]; ok {
			return s, true
		}
	case *ast.BinaryExpr:
		if s, ok := fa.exprSecretTaint(e.X); ok {
			return s, true
		}
		return fa.exprSecretTaint(e.Y)
	case *ast.CallExpr:
		// If passed through a redaction helper, it's mitigated (not secret-tainted)
		if fa.isRedactionCall(e) {
			return "", false
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				imp := fa.pf.Imports[id.Name]
				if imp == "os" && sel.Sel.Name == "Environ" {
					return "os.Environ", true
				}
				if imp == "os" && (sel.Sel.Name == "Getenv" || sel.Sel.Name == "LookupEnv") && len(e.Args) >= 1 {
					if lit, ok := stringLiteral(e.Args[0]); ok && sensitiveEnvRe.MatchString(lit) {
						return "os.Getenv(" + lit + ")", true
					}
				}
				if (imp == "os" || imp == "io/ioutil") && sel.Sel.Name == "ReadFile" && len(e.Args) >= 1 {
					if lit, ok := stringLiteral(e.Args[0]); ok && sensitivePathRe.MatchString(lit) {
						return "sensitive_file(" + lit + ")", true
					}
				}
			}
		}
		for _, arg := range e.Args {
			if s, ok := fa.exprSecretTaint(arg); ok {
				return s, true
			}
		}
	}
	return "", false
}

func (fa *funcAnalyzer) exprErrStackTaint(expr ast.Expr) (string, bool) {
	if expr == nil {
		return "", false
	}
	switch e := expr.(type) {
	case *ast.Ident:
		if s, ok := fa.errStackTaint[e.Name]; ok {
			return s, true
		}
	case *ast.BinaryExpr:
		if s, ok := fa.exprErrStackTaint(e.X); ok {
			return s, true
		}
		return fa.exprErrStackTaint(e.Y)
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				imp := fa.pf.Imports[id.Name]
				if (imp == "runtime/debug" || imp == "runtime") && sel.Sel.Name == "Stack" {
					return "debug.Stack", true
				}
				if imp == "fmt" && sel.Sel.Name == "Sprintf" && len(e.Args) >= 2 {
					if fmtStr, ok := stringLiteral(e.Args[0]); ok && strings.Contains(fmtStr, "%+v") {
						return "fmt.Sprintf(%+v)", true
					}
				}
			}
		}
		for _, arg := range e.Args {
			if s, ok := fa.exprErrStackTaint(arg); ok {
				return s, true
			}
		}
	}
	return "", false
}

func (fa *funcAnalyzer) isRedactionCall(call *ast.CallExpr) bool {
	var fnName string
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		fnName = fn.Name
	case *ast.SelectorExpr:
		fnName = fn.Sel.Name
	}
	if fnName == "" {
		return false
	}
	if g, ok := fa.idx.GuardHelpers[fnName]; ok {
		for _, k := range g.Kinds {
			if k == "secret_redaction" {
				return true
			}
		}
	}
	low := strings.ToLower(fnName)
	return strings.Contains(low, "redact") || strings.Contains(low, "masksecret") ||
		strings.Contains(low, "sanitize") || strings.Contains(low, "filterenv")
}

// ---------------------------------------------------------------------------
// Slice & Argv token extraction
// ---------------------------------------------------------------------------

func (fa *funcAnalyzer) exprToArgToken(expr ast.Expr) argToken {
	src := exprSource(fa.pf, expr)
	if lit, ok := stringLiteral(expr); ok {
		return argToken{
			IsLiteral:    true,
			LiteralValue: lit,
			Src:          src,
		}
	}
	if p, ok := fa.exprTaint(expr); ok {
		role := "positional"
		if head, isOpt := fa.optionFormHead(expr); isOpt {
			role = "option_form"
			if !strings.HasPrefix(strings.TrimLeft(src, "\"'`"), "-") {
				src = head + p
			}
		}
		return argToken{
			IsLiteral:   false,
			Tainted:     true,
			SourceParam: p,
			Role:        role,
			Src:         src,
		}
	}
	return argToken{IsLiteral: false, Src: src}
}

func (fa *funcAnalyzer) optionFormHead(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		if head, ok := fa.optionFormSrc[e.Name]; ok {
			return head, true
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			if lit, ok := stringLiteral(e.X); ok && strings.HasPrefix(lit, "-") {
				return lit, true
			}
		}
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "fmt" && sel.Sel.Name == "Sprintf" && len(e.Args) >= 1 {
				if lit, ok := stringLiteral(e.Args[0]); ok && strings.HasPrefix(lit, "-") {
					if idx := strings.IndexByte(lit, '%'); idx > 0 {
						return lit[:idx], true
					}
					return lit, true
				}
			}
		}
	}
	return "", false
}

func (fa *funcAnalyzer) extractSliceTokens(expr ast.Expr) ([]argToken, bool) {
	switch e := expr.(type) {
	case *ast.CompositeLit:
		// []string{"log", "--oneline", branch}
		if at, ok := e.Type.(*ast.ArrayType); ok {
			if id, ok := at.Elt.(*ast.Ident); ok && id.Name == "string" {
				toks := make([]argToken, 0, len(e.Elts))
				for _, elt := range e.Elts {
					toks = append(toks, fa.exprToArgToken(elt))
				}
				return toks, true
			}
		}
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "append" && len(e.Args) >= 2 {
			var base []argToken
			if baseId, ok := e.Args[0].(*ast.Ident); ok {
				if prev, exists := fa.slices[baseId.Name]; exists {
					base = append(base, prev...)
				}
			}
			for _, a := range e.Args[1:] {
				if aid, ok := a.(*ast.Ident); ok {
					if more, exists := fa.slices[aid.Name]; exists {
						base = append(base, more...)
						continue
					}
				}
				base = append(base, fa.exprToArgToken(a))
			}
			return base, true
		}
	}
	return nil, false
}

// ---------------------------------------------------------------------------
// Guard / Mitigation detection
// ---------------------------------------------------------------------------

func (fa *funcAnalyzer) checkGuardCondition(cond ast.Expr, line int) {
	if cond == nil {
		return
	}
	ast.Inspect(cond, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			fa.checkGuardHelperCall(node, line)
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "HasPrefix":
				if len(node.Args) == 2 {
					if lit, ok := stringLiteral(node.Args[1]); ok && lit == "-" {
						if p, ok := fa.exprTaint(node.Args[0]); ok {
							fa.addMitigation("dash_check", "strings.HasPrefix("+p+", \"-\")", p, line)
						}
					} else {
						// strings.HasPrefix(cleanedPath, baseDir)
						if id, ok := node.Args[0].(*ast.Ident); ok {
							if p, isCleaned := fa.pathCleaned[id.Name]; isCleaned {
								fa.addMitigation("path_confinement", "filepath.Clean/Abs + strings.HasPrefix", p, line)
							}
						} else if p, ok := fa.exprTaint(node.Args[0]); ok {
							// Also accept HasPrefix(filepath.Clean(x), base)
							src := exprSource(fa.pf, node.Args[0])
							if strings.Contains(src, "Clean") || strings.Contains(src, "Abs") || strings.Contains(src, "EvalSymlinks") {
								fa.addMitigation("path_confinement", "filepath.Clean/Abs + strings.HasPrefix", p, line)
							}
						}
					}
				}
			case "Contains":
				if len(node.Args) == 2 {
					// strings.Contains(p, "..")
					if lit, ok := stringLiteral(node.Args[1]); ok && lit == ".." {
						if p, ok := fa.exprTaint(node.Args[0]); ok {
							fa.addMitigation("traversal_check", "strings.Contains("+p+", \"..\")", p, line)
						}
					}
					// slices.Contains(allowedList, p)
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "slices" {
						if p, ok := fa.exprTaint(node.Args[1]); ok {
							fa.addMitigation("allowlist", "slices.Contains allowlist", p, line)
						}
					}
				}
			case "MatchString":
				// regexp.MatchString("^[a-z0-9_-]+$", p) or re.MatchString(p)
				if len(node.Args) == 2 {
					if pat, ok := stringLiteral(node.Args[0]); ok && strictRegexRe.MatchString(pat) {
						if p, ok := fa.exprTaint(node.Args[1]); ok {
							fa.addMitigation("regex_strict", "regexp.MatchString("+pat+")", p, line)
						}
					}
				} else if len(node.Args) == 1 {
					if p, ok := fa.exprTaint(node.Args[0]); ok {
						fa.addMitigation("regex_strict", "regex.MatchString", p, line)
					}
				}
			case "IsLoopback", "IsPrivate", "IsLinkLocalUnicast", "IsLinkLocalMulticast":
				fa.addMitigation("private_ip_block", "net.IP."+sel.Sel.Name+"()", "", line)
			case "Hostname":
				if id, ok := sel.X.(*ast.Ident); ok {
					if p, ok := fa.urlParsed[id.Name]; ok {
						fa.addMitigation("url_host_allowlist", "url.Hostname() check", p, line)
					}
				}
			}

		case *ast.BinaryExpr:
			// x[0] == '-'
			if (node.Op == token.EQL || node.Op == token.NEQ) {
				if bl, ok := node.Y.(*ast.BasicLit); ok && bl.Kind == token.CHAR && bl.Value == "'-'" {
					if idxExpr, ok := node.X.(*ast.IndexExpr); ok {
						if p, ok := fa.exprTaint(idxExpr.X); ok {
							fa.addMitigation("dash_check", p+"[0] == '-'", p, line)
						}
					}
				}
				// u.Host == "example.com" or u.Hostname() == ...
				if sel, ok := node.X.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Host" || sel.Sel.Name == "Hostname") {
					if id, ok := sel.X.(*ast.Ident); ok {
						if p, ok := fa.urlParsed[id.Name]; ok {
							fa.addMitigation("url_host_allowlist", "url.Host check", p, line)
						}
					}
				}
			}

		case *ast.IndexExpr:
			// allowedMap[param] or allowedHosts[u.Hostname()]
			if p, ok := fa.exprTaint(node.Index); ok {
				if id, ok := node.X.(*ast.Ident); ok && !fa.mcpArgsMaps[id.Name] {
					low := strings.ToLower(id.Name)
					if strings.Contains(low, "host") || strings.Contains(low, "domain") {
						fa.addMitigation("url_host_allowlist", id.Name+" allowlist", p, line)
					} else if strings.Contains(low, "allow") || strings.Contains(low, "valid") || strings.Contains(low, "safe") {
						fa.addMitigation("allowlist", id.Name+" map allowlist", p, line)
					}
				}
			}
		}
		return true
	})
}

func (fa *funcAnalyzer) checkSwitchAllowlist(s *ast.SwitchStmt) {
	if s.Tag == nil || s.Body == nil {
		return
	}
	p, ok := fa.exprTaint(s.Tag)
	if !ok {
		return
	}
	litCases := 0
	for _, stmt := range s.Body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		for _, e := range cc.List {
			if _, isLit := stringLiteral(e); isLit {
				litCases++
			}
		}
	}
	if litCases > 0 {
		fa.addMitigation("allowlist", "switch literal allowlist on "+p, p, fa.lineOf(s))
	}
}

func (fa *funcAnalyzer) checkGuardHelperCall(call *ast.CallExpr, line int) {
	var fnName string
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		fnName = fn.Name
	case *ast.SelectorExpr:
		fnName = fn.Sel.Name
	}
	if fnName == "" {
		return
	}
	if gh, ok := fa.idx.GuardHelpers[fnName]; ok {
		for _, arg := range call.Args {
			if p, ok := fa.exprTaint(arg); ok {
				for _, k := range gh.Kinds {
					fa.addMitigation(k, "helper "+gh.Name+"()", p, line)
				}
			}
		}
		return
	}
	// Cross-package/receiver path validator methods (e.g. fs.validatePath(p), security.IsPathAllowed(p))
	low := strings.ToLower(fnName)
	if low == "validatepath" || low == "ispathallowed" || low == "ispathinalloweddirs" ||
		low == "checkpathallowed" || low == "resolveallowedpath" || low == "safepath" {
		for _, arg := range call.Args {
			if p, ok := fa.exprTaint(arg); ok {
				fa.addMitigation("path_confinement", "validator "+fnName+"()", p, line)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Sink inspection (CWE-88, CWE-78, CWE-22, CWE-918, CWE-200, CWE-209)
// ---------------------------------------------------------------------------

func (fa *funcAnalyzer) inspectExprForSinks(expr ast.Expr) {
	if expr == nil || fa.taintOnly {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		line := fa.lineOf(call)
		fa.checkGuardHelperCall(call, line)
		fa.checkInfoLeakCall(call, line)

		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			fa.checkSelectorCallSink(call, fn, line)
		case *ast.Ident:
			fa.checkWrapperCallSink(call, fn.Name, line)
		}
		return true
	})
}

func (fa *funcAnalyzer) checkSelectorCallSink(call *ast.CallExpr, sel *ast.SelectorExpr, line int) {
	method := sel.Sel.Name
	var pkgAlias, impPath string
	if id, ok := sel.X.(*ast.Ident); ok {
		pkgAlias = id.Name
		impPath = fa.pf.Imports[pkgAlias]
	}

	// 1. os/exec: exec.Command / exec.CommandContext
	if impPath == "os/exec" && (method == "Command" || method == "CommandContext") {
		var binExpr ast.Expr
		var argExprs []ast.Expr
		if method == "Command" && len(call.Args) >= 1 {
			binExpr = call.Args[0]
			argExprs = call.Args[1:]
		} else if method == "CommandContext" && len(call.Args) >= 2 {
			binExpr = call.Args[1]
			argExprs = call.Args[2:]
		} else {
			return
		}
		fa.emitExecSink("exec."+method, binExpr, argExprs, line, nil)
		return
	}

	// 2. syscall.Exec(bin, argv, env)
	if impPath == "syscall" && method == "Exec" && len(call.Args) >= 2 {
		fa.emitExecSink("syscall.Exec", call.Args[0], []ast.Expr{call.Args[1]}, line, nil)
		return
	}

	// 3. Filesystem sinks (CWE-22): os.*, io/ioutil.*, path/filepath.Walk*
	if (impPath == "os" || impPath == "io/ioutil" || impPath == "path/filepath") && len(call.Args) >= 1 {
		if fsReadSinks[method] {
			fa.emitPathSink(pkgAlias+"."+method, "read", call.Args[0], line)
			return
		}
		if fsWriteSinks[method] {
			fa.emitPathSink(pkgAlias+"."+method, "write", call.Args[0], line)
			if method == "Rename" && len(call.Args) >= 2 {
				fa.emitPathSink(pkgAlias+"."+method, "write", call.Args[1], line)
			}
			return
		}
	}

	// 4. HTTP / SSRF sinks (CWE-918): net/http & client.Get/Post/Head
	if impPath == "net/http" {
		switch method {
		case "Get", "Post", "PostForm", "Head":
			if len(call.Args) >= 1 {
				fa.emitSSRFSink("http."+method, call.Args[0], line)
			}
			return
		case "NewRequest":
			if len(call.Args) >= 2 {
				fa.emitSSRFSink("http.NewRequest", call.Args[1], line)
			}
			return
		case "NewRequestWithContext":
			if len(call.Args) >= 3 {
				fa.emitSSRFSink("http.NewRequestWithContext", call.Args[2], line)
			}
			return
		}
	}
	// client.Get / client.Post / client.Head / client.Do on an http.Client receiver
	if impPath == "" && (method == "Get" || method == "Post" || method == "PostForm" || method == "Head") && len(call.Args) >= 1 {
		lowRecv := strings.ToLower(exprSource(fa.pf, sel.X))
		if strings.Contains(lowRecv, "client") || strings.Contains(lowRecv, "http") {
			fa.emitSSRFSink("http.Client."+method, call.Args[0], line)
			return
		}
	}
	if impPath == "" && method == "Do" && len(call.Args) >= 1 {
		if reqID, ok := call.Args[0].(*ast.Ident); ok {
			if urlExpr, hasReq := fa.httpReqURL[reqID.Name]; hasReq {
				pol := fa.classifyHTTPClientRedirect(sel.X)
				if pol == "" {
					if cID, ok := sel.X.(*ast.Ident); ok {
						pol = fa.httpClientRed[cID.Name]
					}
				}
				if pol == "permissive" {
					fa.emitSSRFSinkSub("http.Client.Do", urlExpr, line, "redirect_bypass")
					return
				}
			}
		}
	}

	// 5. SQL & Cypher query injection sinks (CWE-89 / CWE-943)
	switch method {
	case "Query", "QueryRow", "Exec", "Raw":
		if len(call.Args) >= 1 {
			fa.emitDBSink(exprSource(fa.pf, sel), call.Args[0], line)
		}
	case "QueryContext", "QueryRowContext", "ExecContext":
		if len(call.Args) >= 2 {
			fa.emitDBSink(exprSource(fa.pf, sel), call.Args[1], line)
		}
	case "Run", "ExecuteQuery":
		if len(call.Args) >= 2 {
			fa.emitDBSink(exprSource(fa.pf, sel), call.Args[1], line)
		} else if len(call.Args) == 1 {
			fa.emitDBSink(exprSource(fa.pf, sel), call.Args[0], line)
		}
	}

	// 6. Package-local exec wrapper method call (e.g. s.runGit(...))
	if impPath == "" {
		fa.checkWrapperCallSink(call, method, line)
	}
}

func (fa *funcAnalyzer) checkWrapperCallSink(call *ast.CallExpr, fnName string, line int) {
	w, ok := fa.idx.Wrappers[fnName]
	if !ok {
		return
	}
	if w.Name == fa.fu.DisplayName {
		return
	}
	var binExpr ast.Expr
	var fixedBin string
	if w.FixedBinary != "" {
		fixedBin = w.FixedBinary
	} else if w.BinaryParam >= 0 && w.BinaryParam < len(call.Args) {
		binExpr = call.Args[w.BinaryParam]
	} else {
		return
	}
	var argExprs []ast.Expr
	if w.ArgsParam >= 0 && w.ArgsParam < len(call.Args) {
		argExprs = call.Args[w.ArgsParam:]
	}
	pol := w.Policy
	if fixedBin != "" {
		fa.emitExecSinkWithBin("wrapper:"+w.Name, fixedBin, false, argExprs, line, &pol)
	} else {
		fa.emitExecSink("wrapper:"+w.Name, binExpr, argExprs, line, &pol)
	}
}

func (fa *funcAnalyzer) emitExecSink(kind string, binExpr ast.Expr, argExprs []ast.Expr, line int, wrapper *WrapperPolicyJSON) {
	binLit, isLit := stringLiteral(binExpr)
	fa.emitExecSinkWithBin(kind, binLit, !isLit, argExprs, line, wrapper)
}

func (fa *funcAnalyzer) emitExecSinkWithBin(kind string, binLit string, binDynamic bool, argExprs []ast.Expr, line int, wrapper *WrapperPolicyJSON) {
	// Expand argExprs (including tracked slice variables like `args...`)
	var tokens []argToken
	for _, ae := range argExprs {
		if id, ok := ae.(*ast.Ident); ok {
			if sl, exists := fa.slices[id.Name]; exists {
				tokens = append(tokens, sl...)
				continue
			}
		}
		if sl, ok := fa.extractSliceTokens(ae); ok {
			tokens = append(tokens, sl...)
			continue
		}
		tokens = append(tokens, fa.exprToArgToken(ae))
	}

	// Check for CWE-78: shell invocation (`sh -c <tainted>`, `bash -c <tainted>`, `cmd /C <tainted>`)
	if !binDynamic {
		if shellFlag, isShell := shellBinaries[strings.ToLower(binLit)]; isShell {
			for i := 0; i < len(tokens)-1; i++ {
				if tokens[i].IsLiteral && strings.ToLower(tokens[i].LiteralValue) == shellFlag {
					cmdTok := tokens[i+1]
					if cmdTok.Tainted {
						binCopy := binLit
						pCopy := cmdTok.SourceParam
						argv := []ArgvElemJSON{
							{Index: 0, IsLiteral: true, LiteralValue: &binCopy, Role: "unknown", Src: binLit},
							{Index: 1, IsLiteral: false, Tainted: true, SourceParam: &pCopy, Role: "shell_cmd", Src: cmdTok.Src},
						}
						fa.candidates = append(fa.candidates, CandidateJSON{
							Tool: fa.buildToolJSON(),
							Site: ExecSiteJSON{
								Kind:          kind + "(shell)",
								Binary:        &binCopy,
								BinaryDynamic: false,
								Argv:          argv,
								File:          fa.pf.Path,
								Line:          line,
							},
							Mitigations:       fa.mitigationsBefore(line),
							ConstrainedParams: fa.constrainedList(),
							CWE:               "CWE-78",
						})
						return
					}
				}
			}
		}
	}

	// Build CWE-88 Candidate argv (argv[0] is the binary)
	var binPtr *string
	if !binDynamic && binLit != "" {
		b := binLit
		binPtr = &b
	}
	argv := make([]ArgvElemJSON, 0, len(tokens)+1)
	argv = append(argv, ArgvElemJSON{
		Index:        0,
		IsLiteral:    !binDynamic,
		LiteralValue: binPtr,
		Tainted:      false,
		Role:         "unknown",
		Src:          binLit,
	})

	anyTainted := false
	for i, tok := range tokens {
		role := tok.Role
		if role == "" {
			role = "unknown"
		}
		// If previous token was a literal flag like "-f" / "--file", mark as option_value
		// (detect.py refines boolean vs value-taking using the KB)
		if tok.Tainted && role == "positional" && i > 0 && tokens[i-1].IsLiteral &&
			strings.HasPrefix(tokens[i-1].LiteralValue, "-") && tokens[i-1].LiteralValue != "--" {
			role = "option_value"
		}
		var litPtr *string
		if tok.IsLiteral {
			lv := tok.LiteralValue
			litPtr = &lv
		}
		var paramPtr *string
		if tok.Tainted && tok.SourceParam != "" {
			p := tok.SourceParam
			paramPtr = &p
			anyTainted = true
		}
		argv = append(argv, ArgvElemJSON{
			Index:        i + 1,
			IsLiteral:    tok.IsLiteral,
			LiteralValue: litPtr,
			Tainted:      tok.Tainted,
			SourceParam:  paramPtr,
			Role:         role,
			Src:          tok.Src,
		})
	}

	if !anyTainted {
		return
	}

	fa.candidates = append(fa.candidates, CandidateJSON{
		Tool: fa.buildToolJSON(),
		Site: ExecSiteJSON{
			Kind:          kind,
			Binary:        binPtr,
			BinaryDynamic: binDynamic,
			Argv:          argv,
			File:          fa.pf.Path,
			Line:          line,
		},
		Mitigations:       fa.mitigationsBefore(line),
		ConstrainedParams: fa.constrainedList(),
		ViaWrapper:        wrapper,
		CWE:               "CWE-88",
	})
}

func (fa *funcAnalyzer) emitPathSink(kind, subcmd string, pathExpr ast.Expr, line int) {
	if _, isLit := stringLiteral(pathExpr); isLit {
		return
	}
	p, ok := fa.exprTaint(pathExpr)
	if !ok {
		return
	}
	bin := "filesystem"
	sub := subcmd
	pCopy := p
	argv := []ArgvElemJSON{
		{Index: 0, IsLiteral: true, LiteralValue: &bin, Role: "unknown", Src: kind},
		{Index: 1, IsLiteral: false, Tainted: true, SourceParam: &pCopy, Role: "path_arg", Src: exprSource(fa.pf, pathExpr)},
	}
	fa.candidates = append(fa.candidates, CandidateJSON{
		Tool: fa.buildToolJSON(),
		Site: ExecSiteJSON{
			Kind:          kind,
			Binary:        &bin,
			BinaryDynamic: false,
			Argv:          argv,
			File:          fa.pf.Path,
			Line:          line,
		},
		Subcommand:        &sub,
		Mitigations:       fa.mitigationsBefore(line),
		ConstrainedParams: fa.constrainedList(),
		CWE:               "CWE-22",
	})
}

func (fa *funcAnalyzer) classifyHTTPClientRedirect(expr ast.Expr) string {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return ""
	}
	sel, ok := cl.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Client" {
		return ""
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "CheckRedirect" {
			valSrc := exprSource(fa.pf, kv.Value)
			if strings.Contains(valSrc, "ErrUseLastResponse") ||
				strings.Contains(valSrc, "IsPrivate") ||
				strings.Contains(valSrc, "IsLoopback") ||
				strings.Contains(valSrc, "allowed") ||
				strings.Contains(valSrc, "validate") {
				return "safe"
			}
			if strings.Contains(valSrc, "return nil") {
				return "permissive"
			}
		}
	}
	return ""
}

func (fa *funcAnalyzer) emitSSRFSink(kind string, urlExpr ast.Expr, line int) {
	fa.emitSSRFSinkSub(kind, urlExpr, line, "")
}

func (fa *funcAnalyzer) emitSSRFSinkSub(kind string, urlExpr ast.Expr, line int, subcmd string) {
	if _, isLit := stringLiteral(urlExpr); isLit {
		return
	}
	if fa.isFixedOriginURL(urlExpr) {
		return
	}
	p, ok := fa.exprTaint(urlExpr)
	if !ok {
		return
	}
	bin := "http"
	pCopy := p
	var subPtr *string
	if subcmd != "" {
		s := subcmd
		subPtr = &s
	}
	argv := []ArgvElemJSON{
		{Index: 0, IsLiteral: true, LiteralValue: &bin, Role: "unknown", Src: kind},
		{Index: 1, IsLiteral: false, Tainted: true, SourceParam: &pCopy, Role: "url_arg", Src: exprSource(fa.pf, urlExpr)},
	}
	fa.candidates = append(fa.candidates, CandidateJSON{
		Tool: fa.buildToolJSON(),
		Site: ExecSiteJSON{
			Kind:          kind,
			Binary:        &bin,
			BinaryDynamic: false,
			Argv:          argv,
			File:          fa.pf.Path,
			Line:          line,
		},
		Subcommand:        subPtr,
		Mitigations:       fa.mitigationsBefore(line),
		ConstrainedParams: fa.constrainedList(),
		CWE:               "CWE-918",
	})
}

func (fa *funcAnalyzer) classifyDynamicQuery(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	if id, ok := expr.(*ast.Ident); ok {
		return fa.dynamicSQL[id.Name]
	}
	isDyn := false
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			isDyn = true
		}
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "fmt" && sel.Sel.Name == "Sprintf" {
				isDyn = true
			}
		}
	}
	if !isDyn {
		return ""
	}
	src := exprSource(fa.pf, expr)
	if goCypherKwRe.MatchString(src) {
		return "cypher"
	}
	if goSQLKeywordRe.MatchString(src) {
		return "sql"
	}
	return ""
}

func (fa *funcAnalyzer) emitDBSink(kind string, queryExpr ast.Expr, line int) {
	if _, isLit := stringLiteral(queryExpr); isLit {
		return
	}
	qkind := fa.classifyDynamicQuery(queryExpr)
	if qkind == "" {
		return
	}
	p, ok := fa.exprTaint(queryExpr)
	if !ok {
		return
	}
	cwe := "CWE-89"
	bin := "sql"
	role := "sql_query"
	sub := "sql_interpolation"
	if qkind == "cypher" {
		cwe = "CWE-943"
		bin = "nosql"
		role = "nosql_query"
		sub = "cypher_interpolation"
	}
	pCopy := p
	argv := []ArgvElemJSON{
		{Index: 0, IsLiteral: true, LiteralValue: &bin, Role: "unknown", Src: kind},
		{Index: 1, IsLiteral: false, Tainted: true, SourceParam: &pCopy, Role: role, Src: exprSource(fa.pf, queryExpr)},
	}
	fa.candidates = append(fa.candidates, CandidateJSON{
		Tool: fa.buildToolJSON(),
		Site: ExecSiteJSON{
			Kind:          kind,
			Binary:        &bin,
			BinaryDynamic: false,
			Argv:          argv,
			File:          fa.pf.Path,
			Line:          line,
		},
		Subcommand:        &sub,
		Mitigations:       fa.mitigationsBefore(line),
		ConstrainedParams: fa.constrainedList(),
		CWE:               cwe,
	})
}

func (fa *funcAnalyzer) checkInfoLeakCall(call *ast.CallExpr, line int) {
	if !fa.fu.IsMCPTool {
		return
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	switch sel.Sel.Name {
	case "NewToolResultText", "NewToolResultError", "NewToolResultJSON", "NewTextContent", "NewToolResponse":
		for _, arg := range call.Args {
			fa.checkInfoLeakExpr(arg, line, sel.Sel.Name)
		}
	}
}

func (fa *funcAnalyzer) checkInfoLeakExpr(expr ast.Expr, line int, sinkKind string) {
	if !fa.fu.IsMCPTool || expr == nil {
		return
	}
	// Avoid duplicating if return expr is already mcp.NewToolResult*(...) handled by checkInfoLeakCall
	if sinkKind == "return" {
		if call, ok := expr.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "NewToolResultText", "NewToolResultError", "NewToolResultJSON", "NewTextContent", "NewToolResponse":
					return
				}
			}
		}
	}

	if sec, ok := fa.exprSecretTaint(expr); ok {
		bin := "sensitive_data"
		srcCopy := sec
		argv := []ArgvElemJSON{
			{Index: 0, IsLiteral: true, LiteralValue: &bin, Role: "unknown", Src: sinkKind},
			{Index: 1, IsLiteral: false, Tainted: true, SourceParam: &srcCopy, Role: "secret_leak", Src: exprSource(fa.pf, expr)},
		}
		fa.candidates = append(fa.candidates, CandidateJSON{
			Tool: fa.buildToolJSON(),
			Site: ExecSiteJSON{
				Kind:          sinkKind,
				Binary:        &bin,
				BinaryDynamic: false,
				Argv:          argv,
				File:          fa.pf.Path,
				Line:          line,
			},
			Mitigations:       fa.mitigationsBefore(line),
			ConstrainedParams: fa.constrainedList(),
			CWE:               "CWE-200",
		})
	}

	if est, ok := fa.exprErrStackTaint(expr); ok {
		bin := "traceback"
		srcCopy := est
		argv := []ArgvElemJSON{
			{Index: 0, IsLiteral: true, LiteralValue: &bin, Role: "unknown", Src: sinkKind},
			{Index: 1, IsLiteral: false, Tainted: true, SourceParam: &srcCopy, Role: "error_leak", Src: exprSource(fa.pf, expr)},
		}
		fa.candidates = append(fa.candidates, CandidateJSON{
			Tool: fa.buildToolJSON(),
			Site: ExecSiteJSON{
				Kind:          sinkKind,
				Binary:        &bin,
				BinaryDynamic: false,
				Argv:          argv,
				File:          fa.pf.Path,
				Line:          line,
			},
			Mitigations:       fa.mitigationsBefore(line),
			ConstrainedParams: fa.constrainedList(),
			CWE:               "CWE-209",
		})
	}
}
