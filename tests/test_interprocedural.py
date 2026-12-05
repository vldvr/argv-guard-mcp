"""Tests for Q2 Sprint 1 interprocedural analysis, taint precision, and terraform KB."""
from __future__ import annotations

from pathlib import Path

from argvguard.kb import load_kb
from argvguard.static import detect, python_backend, tsjs_backend


def _scan_py(tmp_path: Path, files: dict[str, str]):
    paths = []
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        paths.append(p)
    findings, cleared = [], []
    for _, res in python_backend.scan_files(paths, tmp_path):
        assert res.error is None, res.error
        for cand in res.candidates:
            for v in detect.analyze(cand):
                if v.finding is not None:
                    findings.append((cand.tool, v.finding))
                elif v.status == "cleared":
                    cleared.append(v)
    return findings, cleared


def _scan_ts(tmp_path: Path, files: dict[str, str]):
    paths = []
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        paths.append(p)
    reg = tsjs_backend.collect_registry(paths)
    findings, cleared = [], []
    for _, res in tsjs_backend.scan_files(paths, registry=reg):
        assert res.error is None, res.error
        for cand in res.candidates:
            for v in detect.analyze(cand):
                if v.finding is not None:
                    findings.append((cand.tool, v.finding))
                elif v.status == "cleared":
                    cleared.append(v)
    return findings, cleared


# ---- Python: bool ternary & starred expansion ------------------------------

def test_python_bool_ternary_does_not_taint_literal_branches(tmp_path: Path):
    findings, _ = _scan_py(tmp_path, {
        "server.py": """
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("demo")

@mcp.tool()
def git_pull(repo, remote: str, ff_only: bool = False, force: bool = False):
    flags = ["--ff-only"] if ff_only else []
    flag = "-f" if force else "-q"
    repo.git.pull(*flags, flag, remote)
""",
    })
    params = {f.source_param for _, f in findings}
    assert "remote" in params
    assert "ff_only" not in params
    assert "force" not in params


def test_python_ternary_value_branch_still_taints(tmp_path: Path):
    findings, _ = _scan_py(tmp_path, {
        "server.py": """
import subprocess

def run_diff(ref: str, use_ref: bool):
    target = ref if use_ref else "HEAD"
    subprocess.run(["git", "diff", target])
""",
    })
    params = {f.source_param for _, f in findings}
    assert params == {"ref"}


# ---- Python: interprocedural guards, argv templates, return_deps -----------

def test_python_interprocedural_cross_file_guard(tmp_path: Path):
    findings, cleared = _scan_py(tmp_path, {
        "guards.py": """
def assert_no_dash(val: str):
    if val and val.startswith("-"):
        raise ValueError("flag-like")

def assert_safe_ref(ref: str):
    assert_no_dash(ref)

def warn_only(val: str):
    if val.startswith("-"):
        return "bad"
    return None
""",
        "tools.py": """
import subprocess
from guards import assert_safe_ref, warn_only

def safe_pull(remote: str, branch: str):
    assert_safe_ref(remote)
    warn_only(branch)
    subprocess.run(["git", "pull", remote, branch])
""",
    })
    # `remote` is cleared by transitive raising guard; `branch` is NOT cleared by return-only helper
    assert {f.source_param for _, f in findings} == {"branch"}
    assert len(cleared) >= 1


def test_python_argv_template_helper_and_return_deps(tmp_path: Path):
    findings, _ = _scan_py(tmp_path, {
        "helpers.py": """
import os

def context_args(context_lines: int | None):
    return [] if context_lines is None else [f"-U{context_lines}"]

def dangerous_args(out_path: str):
    return [f"--output={out_path}"]

def write_temp(name: str, contents: str) -> str:
    path = os.path.join("/tmp/safe", name)
    return path
""",
        "tools.py": """
import subprocess
from helpers import context_args, dangerous_args, write_temp

def diff_safe(context_lines: int):
    args = ["git", "diff", "--cached", *context_args(context_lines)]
    subprocess.run(args)

def diff_dangerous(out_path: str):
    args = ["git", "diff", *dangerous_args(out_path)]
    subprocess.run(args)

def helm_values(values: str, custom_name: str):
    safe_path = write_temp("values.yaml", values)
    subprocess.run(["helm", "template", "rel", "chart", "-f", safe_path])
    bad_path = write_temp(custom_name, "k: v")
    subprocess.run(["helm", "template", "rel", "chart", "-f", bad_path])
""",
    })
    found = {(f.tool_name, f.source_param) for _, f in findings}
    assert ("diff_safe", "context_lines") not in found
    assert ("diff_dangerous", "out_path") in found
    assert ("helm_values", "values") not in found
    assert ("helm_values", "custom_name") in found


# ---- Python: cross-file re-exports & registry/dispatch reachability --------

def test_python_reach_through_reexports_and_tool_registry(tmp_path: Path):
    findings, _ = _scan_py(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/git/_remote_ops.py": """
def git_pull(repo, remote: str):
    repo.git.pull(remote)
""",
        "pkg/git/operations.py": """
from ._remote_ops import git_pull
""",
        "pkg/registry.py": """
from .git import operations as git_ops

def wrap_repo_op(fn):
    return fn

def ToolDefinition(name, implementation):
    return (name, implementation)

TOOLS = [
    ToolDefinition(name="git_pull", implementation=wrap_repo_op(git_ops.git_pull)),
]
""",
    })
    assert len(findings) == 1
    tool, f = findings[0]
    assert f.tool_name == "git_pull"
    assert tool.is_mcp_tool or tool.tool_reachable


# ---- TS/JS: transitive guards, private helper inheritance, argv helpers, returnDeps

def test_tsjs_transitive_guard_wrapper_and_private_helper(tmp_path: Path):
    findings, _ = _scan_ts(tmp_path, {
        "guards.ts": """
export function assertNotFlagLike(value: string | undefined, label: string): void {
  if (value && value.startsWith("-")) {
    throw new Error(`Invalid ${label}`);
  }
}
""",
        "helm.ts": """
import { execFileSync } from "child_process";
import { assertNotFlagLike } from "./guards.js";

const assertOperandsNotFlagLike = (params: { name: string; chart: string; context?: string }): void => {
  assertNotFlagLike(params.name, "name");
  assertNotFlagLike(params.chart, "chart");
  assertNotFlagLike(params.context, "context");
};

const helmContextArgs = (context?: string): string[] =>
  context ? ["--kube-context", context] : [];

async function installTemplatePrivate(params: { name: string; chart: string; context?: string; valuesFile?: string }) {
  const args = ["template", params.name, params.chart, ...helmContextArgs(params.context)];
  if (params.valuesFile) args.push("-f", params.valuesFile);
  execFileSync("helm", args);
}

export async function installHelmChart(params: { name: string; chart: string; context?: string; valuesFile?: string }) {
  assertOperandsNotFlagLike(params);
  return installTemplatePrivate(params);
}
""",
    })
    # name, chart, context are all cleared; valuesFile (-f) is a real file_read TP
    found = {(f.tool_name, f.source_param) for _, f in findings}
    assert ("installTemplatePrivate", "name") not in found
    assert ("installTemplatePrivate", "chart") not in found
    assert ("installTemplatePrivate", "context") not in found
    assert ("installTemplatePrivate", "valuesFile") in found


def test_tsjs_private_helper_not_inherited_when_caller_unguarded(tmp_path: Path):
    findings, _ = _scan_ts(tmp_path, {
        "guards.ts": """
export function assertNotFlagLike(value: string): void {
  if (value.startsWith("-")) throw new Error("flag");
}
""",
        "ops.ts": """
import { execFileSync } from "child_process";
import { assertNotFlagLike } from "./guards.js";

function runHelper(params: { ref: string }) {
  execFileSync("git", ["diff", params.ref]);
}

export function safeCaller(params: { ref: string }) {
  assertNotFlagLike(params.ref);
  runHelper(params);
}

export function unsafeCaller(params: { ref: string }) {
  runHelper(params);
}
""",
    })
    assert any(f.tool_name == "runHelper" and f.source_param == "ref" for _, f in findings)


def test_tsjs_return_deps_and_bool_ternary(tmp_path: Path):
    findings, _ = _scan_ts(tmp_path, {
        "temp.ts": """
import * as fs from "fs";
import * as path from "path";

export function writeTempFile(name: string, contents: string): string {
  const file = path.join("/tmp/mcp", name);
  fs.writeFileSync(file, contents);
  return file;
}
""",
        "tool.ts": """
import { execFileSync } from "child_process";
import { writeTempFile } from "./temp.js";

export function runHelm(params: { values: string; filename: string; dryRun: boolean }) {
  const mode = params.dryRun ? "--dry-run" : "--debug";
  const safeTmp = writeTempFile("values.yaml", params.values);
  execFileSync("helm", ["template", "rel", "chart", mode, "-f", safeTmp]);

  const badTmp = writeTempFile(params.filename, "k: v");
  execFileSync("helm", ["template", "rel", "chart", "-f", badTmp]);
}
""",
    })
    params = {f.source_param for _, f in findings}
    assert "values" not in params
    assert "dryRun" not in params
    assert "filename" in params


def test_tsjs_return_deps_tracks_array_push_mutation(tmp_path: Path):
    findings, _ = _scan_ts(tmp_path, {
        "rg.ts": """
import { spawn } from "child_process";

function buildCmd(args: { pattern: string }): string[] {
  const cmd: string[] = ["rg"];
  cmd.push(args.pattern);
  return cmd;
}

export function runSearch(args: { pattern: string }) {
  const cmd = buildCmd(args);
  spawn("rg", cmd.slice(1));
}
""",
    })
    assert any(f.binary == "rg" for _, f in findings)


# ---- KB: terraform ---------------------------------------------------------

def test_terraform_kb_detects_positional_injection(tmp_path: Path):
    kb = load_kb()
    assert "terraform" in kb
    assert "tofu" in kb

    findings, _ = _scan_py(tmp_path, {
        "tf.py": """
import subprocess

def tf_init(target_dir: str):
    subprocess.run(["terraform", "init", target_dir])
""",
    })
    assert len(findings) == 1
    _, f = findings[0]
    assert f.binary == "terraform"
    assert f.subcommand == "init"
    assert f.effect.value == "code_exec"
