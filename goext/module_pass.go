package main

import (
	"bufio"
	"go/ast"
	"os"
	"path/filepath"
	"strings"
)

// findGoModule locates the nearest go.mod above dir and returns (modRoot, modulePath).
func findGoModule(dir string) (string, string) {
	cur, err := filepath.Abs(dir)
	if err != nil {
		return "", ""
	}
	for {
		gomod := filepath.Join(cur, "go.mod")
		if f, err := os.Open(gomod); err == nil {
			sc := bufio.NewScanner(f)
			var modPath string
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if strings.HasPrefix(line, "module ") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						modPath = strings.Trim(fields[1], "\"`")
						break
					}
				}
			}
			_ = f.Close()
			if modPath != "" {
				return cur, modPath
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", ""
		}
		cur = parent
	}
}

type modFuncRef struct {
	idx *PackageIndex
	key string
}

// propagateModuleReachability links MCP tool handlers in one package (e.g. cmd/)
// to exported helpers/methods in sibling packages (e.g. pkg/, internal/) within
// the same Go module, propagating both reachability chains and parameter taint.
func propagateModuleReachability(indices map[string]*PackageIndex) {
	if len(indices) <= 1 {
		return
	}

	// Map each local package's Go import path -> *PackageIndex.
	byImport := map[string]*PackageIndex{}
	for dir, idx := range indices {
		modRoot, modPath := findGoModule(dir)
		if modRoot == "" || modPath == "" {
			continue
		}
		absDir, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(modRoot, absDir)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		impPath := modPath
		if relSlash != "." && relSlash != "" {
			impPath = modPath + "/" + relSlash
		}
		byImport[impPath] = idx
	}
	if len(byImport) == 0 {
		return
	}

	// Precompute short-name lookup per package for fast resolution.
	pkgByShort := make(map[*PackageIndex]map[string][]string, len(indices))
	for _, idx := range indices {
		m := map[string][]string{}
		for _, key := range idx.FuncOrder {
			fu := idx.Funcs[key]
			m[fu.DisplayName] = append(m[fu.DisplayName], key)
			if dot := strings.LastIndex(key, "."); dot != -1 {
				meth := key[dot+1:]
				if meth != fu.DisplayName {
					m[meth] = append(m[meth], key)
				}
			}
		}
		pkgByShort[idx] = m
	}

	var queue []modFuncRef
	inQueue := map[modFuncRef]bool{}
	enqueue := func(ref modFuncRef) {
		if !inQueue[ref] {
			inQueue[ref] = true
			queue = append(queue, ref)
		}
	}

	for _, idx := range indices {
		for _, key := range idx.FuncOrder {
			fu := idx.Funcs[key]
			if fu.IsMCPTool || idx.Reach[key].Reachable {
				enqueue(modFuncRef{idx: idx, key: key})
			}
		}
	}

	const maxSteps = 4000
	steps := 0
	for len(queue) > 0 && steps < maxSteps {
		steps++
		cur := queue[0]
		queue = queue[1:]
		delete(inQueue, cur)

		caller := cur.idx.Funcs[cur.key]
		if caller == nil || caller.Body == nil || caller.File == nil {
			continue
		}
		callerReach := cur.idx.Reach[cur.key]
		callerChain := callerReach.Chain
		if len(callerChain) == 0 {
			name := caller.DisplayName
			if caller.IsMCPTool && caller.ToolName != "" {
				name = caller.ToolName
			}
			callerChain = []string{name}
		}

		// Local packages imported by caller's file.
		localImportedPkgs := make([]*PackageIndex, 0, len(caller.File.Imports))
		for _, impPath := range caller.File.Imports {
			if pIdx, ok := byImport[impPath]; ok && pIdx != cur.idx {
				localImportedPkgs = append(localImportedPkgs, pIdx)
			}
		}

		fa := newFuncAnalyzer(cur.idx, caller, true)
		fa.walkBlock(caller.Body)

		ast.Inspect(caller.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			type resolvedTarget struct {
				idx   *PackageIndex
				key   string
				grade string
			}
			var targets []resolvedTarget

			switch fn := call.Fun.(type) {
			case *ast.Ident:
				// Intra-package call from a newly cross-package-reachable helper
				for _, tk := range pkgByShort[cur.idx][fn.Name] {
					if tk != cur.key {
						targets = append(targets, resolvedTarget{cur.idx, tk, "resolved"})
					}
				}
			case *ast.SelectorExpr:
				selName := fn.Sel.Name
				if id, isIdent := fn.X.(*ast.Ident); isIdent {
					if impPath, isImp := caller.File.Imports[id.Name]; isImp {
						// Direct cross-package call: pkgAlias.ExportedFunc(...)
						if tgtIdx, ok := byImport[impPath]; ok {
							cands := pkgByShort[tgtIdx][selName]
							grade := "resolved"
							if len(cands) > 1 {
								grade = "ambiguous"
							}
							for _, tk := range cands {
								targets = append(targets, resolvedTarget{tgtIdx, tk, grade})
							}
						}
						break
					}
				}
				// Method call: could be intra-package OR on an imported local package type
				if localCands := pkgByShort[cur.idx][selName]; len(localCands) > 0 {
					for _, tk := range localCands {
						if tk != cur.key {
							targets = append(targets, resolvedTarget{cur.idx, tk, "resolved"})
						}
					}
				} else if ast.IsExported(selName) && len(localImportedPkgs) > 0 {
					for _, tgtIdx := range localImportedPkgs {
						cands := pkgByShort[tgtIdx][selName]
						grade := "resolved"
						if len(cands) > 1 {
							grade = "ambiguous"
						}
						for _, tk := range cands {
							targets = append(targets, resolvedTarget{tgtIdx, tk, grade})
						}
					}
				}
			}

			if len(targets) == 0 {
				return true
			}

			for _, t := range targets {
				tgtFu := t.idx.Funcs[t.key]
				if tgtFu == nil || tgtFu.IsMCPTool {
					continue
				}
				changed := false
				if !t.idx.Reach[t.key].Reachable {
					newChain := make([]string, 0, len(callerChain)+1)
					newChain = append(newChain, callerChain...)
					newChain = append(newChain, tgtFu.DisplayName)
					grade := t.grade
					if callerReach.Grade == "ambiguous" {
						grade = "ambiguous"
					}
					t.idx.Reach[t.key] = ReachInfo{
						Reachable: true,
						Grade:     grade,
						Chain:     newChain,
					}
					if t.idx.ReachableTaintedParams[t.key] == nil {
						t.idx.ReachableTaintedParams[t.key] = map[int]bool{}
					}
					if t.idx.ReachableNonFixedURLParams[t.key] == nil {
						t.idx.ReachableNonFixedURLParams[t.key] = map[int]bool{}
					}
					changed = true
				}
				tMap := t.idx.ReachableTaintedParams[t.key]
				nfMap := t.idx.ReachableNonFixedURLParams[t.key]
				if tMap == nil {
					tMap = map[int]bool{}
					t.idx.ReachableTaintedParams[t.key] = tMap
				}
				if nfMap == nil {
					nfMap = map[int]bool{}
					t.idx.ReachableNonFixedURLParams[t.key] = nfMap
				}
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
				if changed {
					enqueue(modFuncRef{idx: t.idx, key: t.key})
				}
			}
			return true
		})
	}
}
