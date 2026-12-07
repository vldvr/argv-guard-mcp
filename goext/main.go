package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

type batchInput struct {
	Files []string `json:"files"`
}

func main() {
	var paths []string
	if len(os.Args) > 1 && os.Args[1] == "--stdin" {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
			os.Exit(2)
		}
		var inp batchInput
		if err := json.Unmarshal(raw, &inp); err != nil {
			fmt.Fprintf(os.Stderr, "parse stdin json: %v\n", err)
			os.Exit(2)
		}
		paths = inp.Files
	} else if len(os.Args) > 1 {
		paths = os.Args[1:]
	} else {
		fmt.Fprintln(os.Stderr, "usage: argv-guard-go [--stdin | file1.go ...]")
		os.Exit(2)
	}

	// Group files by parent directory (Go package).
	byDir := map[string][]string{}
	for _, p := range paths {
		dir := filepath.Dir(p)
		byDir[dir] = append(byDir[dir], p)
	}

	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	out := BatchOutput{Files: make(map[string]FileOutput, len(paths))}

	// Pass 1: parse all packages and build intra-package indices.
	indices := make(map[string]*PackageIndex, len(dirs))
	parsedByDir := make(map[string][]*ParsedFile, len(dirs))
	for _, dir := range dirs {
		filePaths := byDir[dir]
		sort.Strings(filePaths)
		parsed := make([]*ParsedFile, 0, len(filePaths))
		for _, p := range filePaths {
			pf := parseGoFile(p)
			parsed = append(parsed, pf)
			out.Files[p] = FileOutput{
				Candidates: []CandidateJSON{},
				Error:      pf.Err,
			}
		}
		parsedByDir[dir] = parsed
		indices[dir] = buildPackageIndex(dir, parsed)
	}

	// Pass 2: propagate cross-package reachability and parameter taint within go.mod.
	propagateModuleReachability(indices)

	// Pass 3: analyze transport & functions with complete module-wide reachability.
	for _, dir := range dirs {
		parsed := parsedByDir[dir]
		idx := indices[dir]
		for _, pf := range parsed {
			tcands := analyzeFileTransport(pf)
			if len(tcands) == 0 {
				continue
			}
			fo := out.Files[pf.Path]
			fo.Candidates = append(fo.Candidates, tcands...)
			out.Files[pf.Path] = fo
		}
		for _, key := range idx.FuncOrder {
			fu := idx.Funcs[key]
			cands := analyzeFunction(idx, fu)
			if len(cands) == 0 {
				continue
			}
			fo := out.Files[fu.File.Path]
			fo.Candidates = append(fo.Candidates, cands...)
			out.Files[fu.File.Path] = fo
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
		os.Exit(1)
	}
}
