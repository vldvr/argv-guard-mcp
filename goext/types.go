package main

// Output JSON schema mirroring argvguard/static/tsjs_backend.py & argvguard/model.py.

type BatchOutput struct {
	Files map[string]FileOutput `json:"files"`
}

type FileOutput struct {
	Candidates []CandidateJSON `json:"candidates"`
	Error      string          `json:"error,omitempty"`
}

type CandidateJSON struct {
	Tool              ToolJSON           `json:"tool"`
	Site              ExecSiteJSON       `json:"site"`
	Subcommand        *string            `json:"subcommand"`
	SubcommandIndex   *int               `json:"subcommand_index"`
	Mitigations       []MitigationJSON   `json:"mitigations"`
	ConstrainedParams []string           `json:"constrained_params"`
	ViaWrapper        *WrapperPolicyJSON `json:"via_wrapper,omitempty"`
	CWE               string             `json:"cwe"`
}

type ToolJSON struct {
	Name          string   `json:"name"`
	Params        []string `json:"params"`
	IsMCPTool     bool     `json:"is_mcp_tool"`
	File          string   `json:"file"`
	Line          int      `json:"line"`
	ToolReachable bool     `json:"tool_reachable"`
	ReachGrade    string   `json:"reach_grade"`
	ReachChain    []string `json:"reach_chain"`
}

type ExecSiteJSON struct {
	Kind          string         `json:"kind"`
	Binary        *string        `json:"binary"`
	BinaryDynamic bool           `json:"binary_dynamic"`
	Argv          []ArgvElemJSON `json:"argv"`
	File          string         `json:"file"`
	Line          int            `json:"line"`
}

type ArgvElemJSON struct {
	Index        int     `json:"index"`
	IsLiteral    bool    `json:"is_literal"`
	LiteralValue *string `json:"literal_value"`
	Tainted      bool    `json:"tainted"`
	SourceParam  *string `json:"source_param"`
	Role         string  `json:"role"`
	Src          string  `json:"src"`
}

type MitigationJSON struct {
	Kind   string  `json:"kind"`
	Detail string  `json:"detail"`
	Param  *string `json:"param"`
	Line   *int    `json:"line,omitempty"`
}

type WrapperPolicyJSON struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Flags  []string `json:"flags"`
	Short  []string `json:"short"`
	Detail string   `json:"detail"`
}
