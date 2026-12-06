package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type ParsedFile struct {
	Path    string
	Src     []byte
	Fset    *token.FileSet
	AST     *ast.File
	Imports map[string]string // local alias -> full import path
	Err     string
}

type FuncUnit struct {
	Key               string // unique key within package (name or Type.Method or anon@file:line)
	DisplayName       string // human-readable name for Tool.Name
	File              *ParsedFile
	Line              int
	Params            []string
	ParamTypes        map[string]string // param name -> base type name (e.g. "MyInput", "CallToolRequest")
	Body              *ast.BlockStmt
	IsMCPTool         bool
	ToolName          string // MCP tool name if registered via AddTool/RegisterTool
	ConstrainedParams map[string]bool
}

type WrapperInfo struct {
	Name        string
	FixedBinary string // non-empty if wrapper hardcodes the binary (e.g. runGit(args ...string))
	BinaryParam int    // index of binary param, or -1 if fixed
	ArgsParam   int    // index of argv slice/variadic param, or -1
	Policy      WrapperPolicyJSON
}

type GuardHelperInfo struct {
	Name  string
	Kinds []string // e.g. ["path_confinement"], ["dash_check"], ["url_host_allowlist"]
}

type CallEdge struct {
	Callee         string
	HasNonLiteral  bool
}

type ReachInfo struct {
	Reachable bool
	Grade     string // "resolved" | "ambiguous"
	Chain     []string
}

type ToolMeta struct {
	ToolName          string
	ConstrainedParams map[string]bool
}

type PackageIndex struct {
	Dir           string
	Files         []*ParsedFile
	Funcs         map[string]*FuncUnit
	FuncOrder     []string
	Structs       map[string]map[string]string // structName -> {FieldName: jsonTagOrFieldName}
	Wrappers      map[string]*WrapperInfo
	GuardHelpers  map[string]*GuardHelperInfo
	ToolVars                   map[string]ToolMeta     // varName -> ToolMeta from mcp.NewTool(...)
	Reach                      map[string]ReachInfo
	ReachableTaintedParams     map[string]map[int]bool // reachable helper key -> param indices receiving tainted args
	ReachableNonFixedURLParams map[string]map[int]bool // reachable helper key -> param indices receiving non-fixed-origin tainted args
}

func parseGoFile(path string) *ParsedFile {
	pf := &ParsedFile{
		Path:    path,
		Fset:    token.NewFileSet(),
		Imports: map[string]string{},
	}
	src, err := os.ReadFile(path)
	if err != nil {
		pf.Err = err.Error()
		return pf
	}
	pf.Src = src
	f, err := parser.ParseFile(pf.Fset, path, src, 0)
	if err != nil {
		pf.Err = err.Error()
		return pf
	}
	pf.AST = f
	for _, imp := range f.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(impPath, "/")
			alias = parts[len(parts)-1]
		}
		if alias != "" && alias != "_" && alias != "." {
			pf.Imports[alias] = impPath
		}
	}
	return pf
}

func stringLiteral(expr ast.Expr) (string, bool) {
	bl, ok := expr.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	if err != nil {
		return "", false
	}
	return s, true
}

func exprSource(pf *ParsedFile, expr ast.Expr) string {
	if expr == nil || pf == nil || pf.Fset == nil || len(pf.Src) == 0 {
		return ""
	}
	start := pf.Fset.Position(expr.Pos()).Offset
	end := pf.Fset.Position(expr.End()).Offset
	if start < 0 || end < start || end > len(pf.Src) {
		return ""
	}
	s := strings.TrimSpace(string(pf.Src[start:end]))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		s = s[:117] + "..."
	}
	return s
}

func baseTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return baseTypeName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.ArrayType:
		return "[]" + baseTypeName(t.Elt)
	case *ast.Ellipsis:
		return "..." + baseTypeName(t.Elt)
	case *ast.MapType:
		return "map"
	}
	return ""
}

func recvTypeName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	return baseTypeName(fd.Recv.List[0].Type)
}

func extractParams(ft *ast.FuncType) ([]string, map[string]string) {
	var params []string
	ptypes := map[string]string{}
	if ft == nil || ft.Params == nil {
		return params, ptypes
	}
	for _, field := range ft.Params.List {
		tname := baseTypeName(field.Type)
		if len(field.Names) == 0 {
			continue
		}
		for _, n := range field.Names {
			if n.Name == "_" {
				continue
			}
			params = append(params, n.Name)
			ptypes[n.Name] = tname
		}
	}
	return params, ptypes
}

func isMCPHandlerSignature(ft *ast.FuncType) bool {
	if ft == nil || ft.Params == nil {
		return false
	}
	hasReqParam := false
	for _, field := range ft.Params.List {
		t := baseTypeName(field.Type)
		if t == "CallToolRequest" || t == "CallToolParams" || t == "CallToolParamsFor" {
			hasReqParam = true
			break
		}
	}
	if ft.Results != nil && len(ft.Results.List) > 0 {
		for _, field := range ft.Results.List {
			t := baseTypeName(field.Type)
			if t == "CallToolResult" || t == "ToolResponse" {
				return true
			}
		}
		return false
	}
	return hasReqParam
}

func buildPackageIndex(dir string, files []*ParsedFile) *PackageIndex {
	idx := &PackageIndex{
		Dir:                        dir,
		Files:                      files,
		Funcs:                      map[string]*FuncUnit{},
		Structs:                    map[string]map[string]string{},
		Wrappers:                   map[string]*WrapperInfo{},
		GuardHelpers:               map[string]*GuardHelperInfo{},
		ToolVars:                   map[string]ToolMeta{},
		Reach:                      map[string]ReachInfo{},
		ReachableTaintedParams:     map[string]map[int]bool{},
		ReachableNonFixedURLParams: map[string]map[int]bool{},
	}

	// 1. Collect struct definitions (for typed MCP input structs) and top-level funcs/methods.
	for _, pf := range files {
		if pf.AST == nil {
			continue
		}
		for _, decl := range pf.AST.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok == token.TYPE {
					for _, spec := range d.Specs {
						ts, ok := spec.(*ast.TypeSpec)
						if !ok {
							continue
						}
						st, ok := ts.Type.(*ast.StructType)
						if !ok || st.Fields == nil {
							continue
						}
						fields := map[string]string{}
						for _, f := range st.Fields.List {
							tagName := ""
							if f.Tag != nil {
								if raw, err := strconv.Unquote(f.Tag.Value); err == nil {
									jt := reflect.StructTag(raw).Get("json")
									if jt != "" && jt != "-" {
										tagName = strings.Split(jt, ",")[0]
									}
								}
							}
							for _, n := range f.Names {
								if tagName != "" {
									fields[n.Name] = tagName
								} else {
									fields[n.Name] = n.Name
								}
							}
						}
						idx.Structs[ts.Name.Name] = fields
					}
				}
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				recv := recvTypeName(d)
				key := d.Name.Name
				if recv != "" {
					key = recv + "." + d.Name.Name
				}
				params, ptypes := extractParams(d.Type)
				fu := &FuncUnit{
					Key:               key,
					DisplayName:       d.Name.Name,
					File:              pf,
					Line:              pf.Fset.Position(d.Pos()).Line,
					Params:            params,
					ParamTypes:        ptypes,
					Body:              d.Body,
					IsMCPTool:         isMCPHandlerSignature(d.Type),
					ConstrainedParams: map[string]bool{},
				}
				idx.Funcs[key] = fu
				idx.FuncOrder = append(idx.FuncOrder, key)
			}
		}
	}

	// 2. Discover MCP tool registrations (mcp-go, go-sdk/mcp, mcp-golang).
	for _, pf := range files {
		if pf.AST == nil {
			continue
		}
		idx.discoverMCPTools(pf)
	}

	// 3. Discover package-local exec wrappers and Q3/CWE-88 guard helpers.
	for _, key := range idx.FuncOrder {
		fu := idx.Funcs[key]
		if w := detectExecWrapper(fu); w != nil {
			idx.Wrappers[fu.Key] = w
			idx.Wrappers[fu.DisplayName] = w
		}
		if g := detectGuardHelper(fu); g != nil {
			idx.GuardHelpers[fu.Key] = g
			idx.GuardHelpers[fu.DisplayName] = g
		}
	}

	// 4. Build call graph and compute BFS reachability from MCP tool entries.
	idx.computeReachability()

	// 5. Propagate argument taint from MCP tools into reachable package-local helpers.
	idx.computeInterproceduralTaint()

	return idx
}

func extractNewToolMeta(call *ast.CallExpr) (ToolMeta, bool) {
	meta := ToolMeta{ConstrainedParams: map[string]bool{}}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "NewTool" || len(call.Args) == 0 {
		return meta, false
	}
	name, ok := stringLiteral(call.Args[0])
	if !ok {
		return meta, false
	}
	meta.ToolName = name
	for _, arg := range call.Args[1:] {
		optCall, ok := arg.(*ast.CallExpr)
		if !ok {
			continue
		}
		optSel, ok := optCall.Fun.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		// mcp.WithString("param", mcp.Enum("a", "b"), ...)
		if strings.HasPrefix(optSel.Sel.Name, "With") && len(optCall.Args) >= 2 {
			pName, ok := stringLiteral(optCall.Args[0])
			if !ok {
				continue
			}
			for _, sub := range optCall.Args[1:] {
				if subCall, ok := sub.(*ast.CallExpr); ok {
					if subSel, ok := subCall.Fun.(*ast.SelectorExpr); ok {
						if subSel.Sel.Name == "Enum" || subSel.Sel.Name == "WithEnum" {
							meta.ConstrainedParams[pName] = true
						}
					}
				}
			}
		}
	}
	return meta, true
}

func extractStructToolName(expr ast.Expr) string {
	// &mcp.Tool{Name: "foo"} or mcp.Tool{Name: "foo"}
	if u, ok := expr.(*ast.UnaryExpr); ok {
		expr = u.X
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return ""
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Name" {
			if s, ok := stringLiteral(kv.Value); ok {
				return s
			}
		}
	}
	return ""
}

func (idx *PackageIndex) bindToolHandler(pf *ParsedFile, handlerExpr ast.Expr, meta ToolMeta) {
	switch h := handlerExpr.(type) {
	case *ast.FuncLit:
		line := pf.Fset.Position(h.Pos()).Line
		tName := meta.ToolName
		if tName == "" {
			tName = "tool_" + strconv.Itoa(line)
		}
		key := tName + "@" + filepath.Base(pf.Path) + ":" + strconv.Itoa(line)
		params, ptypes := extractParams(h.Type)
		fu := &FuncUnit{
			Key:               key,
			DisplayName:       tName,
			File:              pf,
			Line:              line,
			Params:            params,
			ParamTypes:        ptypes,
			Body:              h.Body,
			IsMCPTool:         true,
			ToolName:          tName,
			ConstrainedParams: copyBoolMap(meta.ConstrainedParams),
		}
		idx.Funcs[key] = fu
		idx.FuncOrder = append(idx.FuncOrder, key)
	case *ast.Ident:
		if fu, ok := idx.Funcs[h.Name]; ok {
			fu.IsMCPTool = true
			if meta.ToolName != "" {
				fu.ToolName = meta.ToolName
				fu.DisplayName = meta.ToolName
			}
			for p := range meta.ConstrainedParams {
				fu.ConstrainedParams[p] = true
			}
		}
	case *ast.SelectorExpr:
		// srv.handleFoo -> match by method name
		method := h.Sel.Name
		for _, fu := range idx.Funcs {
			if fu.DisplayName == method {
				fu.IsMCPTool = true
				if meta.ToolName != "" {
					fu.ToolName = meta.ToolName
					fu.DisplayName = meta.ToolName
				}
				for p := range meta.ConstrainedParams {
					fu.ConstrainedParams[p] = true
				}
			}
		}
	}
}

func (idx *PackageIndex) discoverMCPTools(pf *ParsedFile) {
	// Pass A: find `toolVar := mcp.NewTool(...)`
	ast.Inspect(pf.AST, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, rhs := range assign.Rhs {
			call, ok := rhs.(*ast.CallExpr)
			if !ok {
				continue
			}
			if meta, ok := extractNewToolMeta(call); ok {
				if id, ok := assign.Lhs[i].(*ast.Ident); ok {
					idx.ToolVars[id.Name] = meta
				}
			}
		}
		return true
	})

	// Pass B: find AddTool / AddTools / RegisterTool calls
	ast.Inspect(pf.AST, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "AddTool":
			// mcp-go: s.AddTool(tool, handler)  (2 args)
			// go-sdk: mcp.AddTool(s, &mcp.Tool{Name: ...}, handler) (3 args)
			var toolArg, handlerArg ast.Expr
			if len(call.Args) == 2 {
				toolArg, handlerArg = call.Args[0], call.Args[1]
			} else if len(call.Args) == 3 {
				toolArg, handlerArg = call.Args[1], call.Args[2]
			} else {
				return true
			}
			meta := idx.resolveToolMeta(toolArg)
			idx.bindToolHandler(pf, handlerArg, meta)

		case "AddTools":
			// s.AddTools(server.ServerTool{Tool: ..., Handler: ...}, ...)
			for _, arg := range call.Args {
				cl, ok := arg.(*ast.CompositeLit)
				if !ok {
					continue
				}
				var toolArg, handlerArg ast.Expr
				for _, elt := range cl.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if id, ok := kv.Key.(*ast.Ident); ok {
						if id.Name == "Tool" {
							toolArg = kv.Value
						} else if id.Name == "Handler" {
							handlerArg = kv.Value
						}
					}
				}
				if handlerArg != nil {
					meta := idx.resolveToolMeta(toolArg)
					idx.bindToolHandler(pf, handlerArg, meta)
				}
			}

		case "RegisterTool":
			// mcp-golang: server.RegisterTool("name", "desc", handler)
			if len(call.Args) >= 3 {
				meta := ToolMeta{ConstrainedParams: map[string]bool{}}
				if name, ok := stringLiteral(call.Args[0]); ok {
					meta.ToolName = name
				}
				idx.bindToolHandler(pf, call.Args[len(call.Args)-1], meta)
			}
		}
		return true
	})
}

func (idx *PackageIndex) resolveToolMeta(expr ast.Expr) ToolMeta {
	if expr == nil {
		return ToolMeta{ConstrainedParams: map[string]bool{}}
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		if meta, ok := extractNewToolMeta(call); ok {
			return meta
		}
	}
	if id, ok := expr.(*ast.Ident); ok {
		if meta, ok := idx.ToolVars[id.Name]; ok {
			return meta
		}
	}
	if name := extractStructToolName(expr); name != "" {
		return ToolMeta{ToolName: name, ConstrainedParams: map[string]bool{}}
	}
	return ToolMeta{ConstrainedParams: map[string]bool{}}
}

func copyBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// Exec wrapper detection (package-local functions forwarding to exec.Command*)
// ---------------------------------------------------------------------------

func detectExecWrapper(fu *FuncUnit) *WrapperInfo {
	if fu.IsMCPTool || fu.Body == nil || len(fu.Params) == 0 {
		return nil
	}
	paramIdx := map[string]int{}
	for i, p := range fu.Params {
		paramIdx[p] = i
	}

	var fixedBin string
	binParam := -1
	argsParam := -1
	foundSink := false

	ast.Inspect(fu.Body, func(n ast.Node) bool {
		if foundSink {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgId, ok := sel.X.(*ast.Ident)
		if !ok || fu.File.Imports[pkgId.Name] != "os/exec" {
			return true
		}
		var binArg ast.Expr
		var rest []ast.Expr
		if sel.Sel.Name == "Command" && len(call.Args) >= 1 {
			binArg = call.Args[0]
			rest = call.Args[1:]
		} else if sel.Sel.Name == "CommandContext" && len(call.Args) >= 2 {
			binArg = call.Args[1]
			rest = call.Args[2:]
		} else {
			return true
		}

		// Must forward a slice/variadic args param to be a generic wrapper
		if len(rest) == 1 {
			if id, ok := rest[0].(*ast.Ident); ok {
				if idx, exists := paramIdx[id.Name]; exists {
					argsParam = idx
					if lit, ok := stringLiteral(binArg); ok {
						fixedBin = lit
					} else if bid, ok := binArg.(*ast.Ident); ok {
						if bidx, exists := paramIdx[bid.Name]; exists {
							binParam = bidx
						}
					}
					if fixedBin != "" || binParam >= 0 {
						foundSink = true
					}
				}
			}
		}
		return !foundSink
	})

	if !foundSink {
		return nil
	}

	policy := analyzeWrapperPolicy(fu)
	policy.Name = fu.DisplayName
	return &WrapperInfo{
		Name:        fu.DisplayName,
		FixedBinary: fixedBin,
		BinaryParam: binParam,
		ArgsParam:   argsParam,
		Policy:      policy,
	}
}

func analyzeWrapperPolicy(fu *FuncUnit) WrapperPolicyJSON {
	hasDashCheck := false
	deniedLong := map[string]bool{}
	deniedShort := map[string]bool{}
	hasOtherGuard := false

	ast.Inspect(fu.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "HasPrefix" && len(node.Args) == 2 {
					if lit, ok := stringLiteral(node.Args[1]); ok && lit == "-" {
						hasDashCheck = true
					}
				}
			}
		case *ast.SwitchStmt:
			for _, stmt := range node.Body.List {
				cc, ok := stmt.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, e := range cc.List {
					if lit, ok := stringLiteral(e); ok && strings.HasPrefix(lit, "-") {
						addNormalizedFlag(lit, deniedLong, deniedShort)
					}
				}
			}
		case *ast.CompositeLit:
			// map[string]bool{"--upload-pack": true} or []string{"--upload-pack"}
			for _, elt := range node.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if lit, ok := stringLiteral(kv.Key); ok && strings.HasPrefix(lit, "-") {
						addNormalizedFlag(lit, deniedLong, deniedShort)
					}
				} else if lit, ok := stringLiteral(elt); ok && strings.HasPrefix(lit, "-") {
					addNormalizedFlag(lit, deniedLong, deniedShort)
				}
			}
		case *ast.IfStmt:
			if containsReturnError(node.Body) {
				hasOtherGuard = true
			}
		}
		return true
	})

	if hasDashCheck {
		return WrapperPolicyJSON{
			Kind:   "deny_dash",
			Flags:  []string{},
			Short:  []string{},
			Detail: "rejects any token starting with '-'",
		}
	}
	if len(deniedLong) > 0 || len(deniedShort) > 0 {
		return WrapperPolicyJSON{
			Kind:   "denylist",
			Flags:  sortedKeys(deniedLong),
			Short:  sortedKeys(deniedShort),
			Detail: "flag-name denylist",
		}
	}
	if hasOtherGuard {
		return WrapperPolicyJSON{
			Kind:   "unknown",
			Flags:  []string{},
			Short:  []string{},
			Detail: "guard present, policy unreadable",
		}
	}
	return WrapperPolicyJSON{
		Kind:   "passthrough",
		Flags:  []string{},
		Short:  []string{},
		Detail: "no argv validation",
	}
}

func addNormalizedFlag(raw string, longs, shorts map[string]bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "--") {
		s = strings.TrimLeft(s, "-")
		s = strings.SplitN(s, "=", 2)[0]
		s = strings.ReplaceAll(strings.ToLower(s), "_", "-")
		if s != "" {
			longs[s] = true
		}
	} else if strings.HasPrefix(s, "-") && len(s) >= 2 {
		body := strings.SplitN(s[1:], "=", 2)[0]
		if len(body) >= 1 {
			shorts[body[:1]] = true
		}
	}
}

func containsReturnError(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.ReturnStmt); ok {
			found = true
			return false
		}
		return true
	})
	return found
}

// ---------------------------------------------------------------------------
// Package-local guard helper detection
// ---------------------------------------------------------------------------

func detectGuardHelper(fu *FuncUnit) *GuardHelperInfo {
	if fu.Body == nil || len(fu.Params) == 0 {
		return nil
	}
	kinds := map[string]bool{}
	lowerName := strings.ToLower(fu.DisplayName)
	if strings.Contains(lowerName, "redact") || strings.Contains(lowerName, "sanitize") ||
		strings.Contains(lowerName, "masksecret") || strings.Contains(lowerName, "filterenv") {
		kinds["secret_redaction"] = true
	}

	hasPathClean := false
	hasPrefixOrRel := false
	hasURLParse := false
	hasHostCheck := false
	hasPrivateIP := false

	ast.Inspect(fu.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "HasPrefix":
			if len(call.Args) == 2 {
				if lit, ok := stringLiteral(call.Args[1]); ok && lit == "-" {
					kinds["dash_check"] = true
				} else {
					hasPrefixOrRel = true
				}
			}
		case "Contains":
			if len(call.Args) == 2 {
				if lit, ok := stringLiteral(call.Args[1]); ok && lit == ".." {
					kinds["traversal_check"] = true
				}
			}
		case "Clean", "Abs", "EvalSymlinks":
			hasPathClean = true
		case "Rel":
			hasPrefixOrRel = true
		case "Base":
			if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "filepath" || id.Name == "path") {
				kinds["path_basename"] = true
			}
		case "Parse":
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "url" {
				hasURLParse = true
			}
		case "Hostname":
			hasHostCheck = true
		case "IsLoopback", "IsPrivate", "IsLinkLocalUnicast", "IsLinkLocalMulticast", "IsUnspecified":
			hasPrivateIP = true
		}
		return true
	})

	if hasPathClean && hasPrefixOrRel {
		kinds["path_confinement"] = true
	}
	if hasURLParse && hasHostCheck {
		kinds["url_host_allowlist"] = true
	}
	if hasPrivateIP {
		kinds["private_ip_block"] = true
	}

	if len(kinds) == 0 {
		return nil
	}
	return &GuardHelperInfo{
		Name:  fu.DisplayName,
		Kinds: sortedKeys(kinds),
	}
}

// ---------------------------------------------------------------------------
// Package-local call graph & BFS reachability from MCP tool handlers
// ---------------------------------------------------------------------------

func (idx *PackageIndex) computeReachability() {
	// Map short method/func name -> list of FuncUnit keys in this package
	byShort := map[string][]string{}
	for _, key := range idx.FuncOrder {
		fu := idx.Funcs[key]
		byShort[fu.DisplayName] = append(byShort[fu.DisplayName], key)
	}

	edges := map[string][]CallEdge{}
	for _, key := range idx.FuncOrder {
		fu := idx.Funcs[key]
		if fu.Body == nil {
			continue
		}
		ast.Inspect(fu.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var calleeName string
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				calleeName = fn.Name
			case *ast.SelectorExpr:
				// Only resolve receiver calls (not imported stdlib/external packages)
				if id, ok := fn.X.(*ast.Ident); ok {
					if _, isImp := fu.File.Imports[id.Name]; isImp {
						return true
					}
				}
				calleeName = fn.Sel.Name
			default:
				return true
			}
			targets := byShort[calleeName]
			if len(targets) == 0 {
				return true
			}
			hasNonLit := false
			for _, arg := range call.Args {
				if _, isLit := stringLiteral(arg); !isLit {
					if _, isBasic := arg.(*ast.BasicLit); !isBasic {
						hasNonLit = true
						break
					}
				}
			}
			for _, tgt := range targets {
				if tgt == key {
					continue
				}
				edges[key] = append(edges[key], CallEdge{Callee: tgt, HasNonLiteral: hasNonLit})
			}
			return true
		})
	}

	type item struct {
		key   string
		grade string
		chain []string
	}
	var queue []item
	for _, key := range idx.FuncOrder {
		fu := idx.Funcs[key]
		if fu.IsMCPTool {
			info := ReachInfo{Reachable: true, Grade: "resolved", Chain: []string{fu.DisplayName}}
			idx.Reach[key] = info
			queue = append(queue, item{key: key, grade: "resolved", chain: info.Chain})
		}
	}

	rank := func(g string) int {
		if g == "resolved" {
			return 2
		}
		if g == "ambiguous" {
			return 1
		}
		return 0
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range edges[cur.key] {
			nextGrade := cur.grade
			if !e.HasNonLiteral {
				nextGrade = "ambiguous"
			}
			prev, seen := idx.Reach[e.Callee]
			if !seen || rank(nextGrade) > rank(prev.Grade) {
				nextChain := append(append([]string{}, cur.chain...), idx.Funcs[e.Callee].DisplayName)
				info := ReachInfo{Reachable: true, Grade: nextGrade, Chain: nextChain}
				idx.Reach[e.Callee] = info
				queue = append(queue, item{key: e.Callee, grade: nextGrade, chain: nextChain})
			}
		}
	}
}

func (idx *PackageIndex) computeInterproceduralTaint() {
	byShort := map[string][]string{}
	for _, key := range idx.FuncOrder {
		fu := idx.Funcs[key]
		byShort[fu.DisplayName] = append(byShort[fu.DisplayName], key)
	}

	var queue []string
	inQueue := map[string]bool{}
	for _, key := range idx.FuncOrder {
		fu := idx.Funcs[key]
		if fu.IsMCPTool {
			queue = append(queue, key)
			inQueue[key] = true
		} else if idx.Reach[key].Reachable {
			idx.ReachableTaintedParams[key] = map[int]bool{}
			idx.ReachableNonFixedURLParams[key] = map[int]bool{}
		}
	}
	if len(queue) == 0 {
		return
	}

	const maxSteps = 2000
	steps := 0
	for len(queue) > 0 && steps < maxSteps {
		steps++
		callerKey := queue[0]
		queue = queue[1:]
		delete(inQueue, callerKey)

		caller := idx.Funcs[callerKey]
		if caller == nil || caller.Body == nil || caller.File == nil {
			continue
		}

		fa := newFuncAnalyzer(idx, caller, true)
		fa.walkBlock(caller.Body)

		ast.Inspect(caller.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var calleeName string
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				calleeName = fn.Name
			case *ast.SelectorExpr:
				if id, ok := fn.X.(*ast.Ident); ok {
					if _, isImp := caller.File.Imports[id.Name]; isImp {
						return true
					}
				}
				calleeName = fn.Sel.Name
			default:
				return true
			}
			targets := byShort[calleeName]
			if len(targets) == 0 {
				return true
			}
			for _, tgt := range targets {
				if tgt == callerKey {
					continue
				}
				tgtFu := idx.Funcs[tgt]
				if tgtFu == nil || tgtFu.IsMCPTool || !idx.Reach[tgt].Reachable {
					continue
				}
				tMap := idx.ReachableTaintedParams[tgt]
				nfMap := idx.ReachableNonFixedURLParams[tgt]
				changed := false
				for i, argExpr := range call.Args {
					if _, tainted := fa.exprTaint(argExpr); tainted {
						if !tMap[i] {
							tMap[i] = true
							changed = true
						}
						if !fa.isFixedOriginURL(argExpr) && !nfMap[i] {
							nfMap[i] = true
							changed = true
						}
					}
				}
				if changed && !inQueue[tgt] {
					queue = append(queue, tgt)
					inQueue[tgt] = true
				}
			}
			return true
		})
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
