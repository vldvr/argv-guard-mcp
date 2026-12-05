"""Tests for Q2 Sprint 2: MCP SDK schema validation (Pydantic, Enum, Zod) & regex guards."""
from __future__ import annotations

from pathlib import Path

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
                    findings.append(v.finding)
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
                    findings.append(v.finding)
                elif v.status == "cleared":
                    cleared.append(v)
    return findings, cleared


# ---- Python: Literal, Enum, Field(pattern=...), Pydantic BaseModel, re.match

def test_python_enum_and_literal_fail_closed(tmp_path: Path):
    findings, _ = _scan_py(tmp_path, {
        "server.py": """
import subprocess
from enum import Enum
from typing import Literal, Optional

class SafeRemote(str, Enum):
    ORIGIN = "origin"
    UPSTREAM = "upstream"

class UnsafeRemote(str, Enum):
    ORIGIN = "origin"
    EVIL = "--upload-pack=evil"

def run_pull(
    safe_enum: SafeRemote,
    unsafe_enum: UnsafeRemote,
    safe_lit: Optional[Literal["main", "dev"]],
    unsafe_lit: Literal["main", "-f"],
    bare_int: int,
):
    subprocess.run(["git", "pull", safe_enum, unsafe_enum, safe_lit, unsafe_lit, str(bare_int)])
""",
    })
    params = {f.source_param for f in findings}
    assert "safe_enum" not in params
    assert "safe_lit" not in params
    # Unsafe enum/Literal containing '-' and bare int (could be -1) stay flagged
    assert "unsafe_enum" in params
    assert "unsafe_lit" in params
    assert "bare_int" in params


def test_python_pydantic_field_regex_and_base_model(tmp_path: Path):
    findings, _ = _scan_py(tmp_path, {
        "models.py": """
from typing import Annotated, Literal
from pydantic import BaseModel, Field, field_validator

class PullInput(BaseModel):
    remote: Literal["origin", "upstream"]
    safe_ref: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._/-]*$")
    unsafe_ref: str = Field(pattern=r"^[a-zA-Z0-9._-]+$")
    validated_ref: str
    values_file: str = Field(pattern=r"^[a-zA-Z0-9/_.-]+$")

    @field_validator("validated_ref")
    @classmethod
    def no_dash(cls, v: str) -> str:
        if v.startswith("-"):
            raise ValueError("flag-like")
        return v
""",
        "tools.py": """
import subprocess
from typing import Annotated
from pydantic import Field
from models import PullInput

def git_pull(params: PullInput):
    subprocess.run(["git", "pull", params.remote, params.safe_ref, params.unsafe_ref, params.validated_ref])

def helm_template(params: PullInput):
    # Regex prevents leading '-' (POSITIONAL), NOT arbitrary file path in `-f` (OPTION_VALUE)!
    subprocess.run(["helm", "template", "rel", "chart", "-f", params.values_file])

def direct_annotated(
    good: Annotated[str, Field(pattern=r"^[A-Za-z0-9]+$")],
    bad_unanchored: Annotated[str, Field(pattern=r"[A-Za-z0-9]+")],
    nonneg: Annotated[int, Field(ge=0)],
):
    subprocess.run(["git", "diff", good, bad_unanchored, str(nonneg)])
""",
    })
    found = {(f.tool_name, f.source_param) for f in findings}
    assert ("git_pull", "params.remote") not in found
    assert ("git_pull", "params.safe_ref") not in found
    assert ("git_pull", "params.validated_ref") not in found
    assert ("git_pull", "params.unsafe_ref") in found
    # Regex does NOT clear OPTION_VALUE of dangerous `-f` flag
    assert ("helm_template", "params.values_file") in found
    assert ("direct_annotated", "good") not in found
    assert ("direct_annotated", "nonneg") not in found
    assert ("direct_annotated", "bad_unanchored") in found


def test_python_inline_regex_guard(tmp_path: Path):
    findings, _ = _scan_py(tmp_path, {
        "server.py": """
import re, subprocess

SAFE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

def run_diff(safe_ref: str, compiled_ref: str, unanchored: str):
    if not re.fullmatch(r"^[a-zA-Z0-9]+$", safe_ref):
        raise ValueError("bad")
    if not SAFE_RE.match(compiled_ref):
        raise ValueError("bad")
    if not re.match(r"[a-z]+", unanchored):
        raise ValueError("bad")
    subprocess.run(["git", "diff", safe_ref, compiled_ref, unanchored])
""",
    })
    assert {f.source_param for f in findings} == {"unanchored"}


# ---- TypeScript/JS: Zod schemas (inline tool, registerTool, .parse) & regex -

def test_tsjs_zod_inline_tool_and_register_tool(tmp_path: Path):
    findings, _ = _scan_ts(tmp_path, {
        "server.ts": """
import { execFileSync } from "child_process";
import { z } from "zod";

declare const server: any;

server.tool(
  "git_diff",
  {
    mode: z.enum(["stat", "shortstat"]).optional().default("stat"),
    unsafeEnum: z.enum(["stat", "--output=/tmp/x"]),
    safeRef: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/),
    unsafeRef: z.string().regex(/^[a-zA-Z0-9._-]+$/),
    limit: z.number().int().min(0),
    rawRef: z.string(),
  },
  async ({ mode, unsafeEnum, safeRef, unsafeRef, limit, rawRef }) => {
    execFileSync("git", ["diff", mode, unsafeEnum, safeRef, unsafeRef, String(limit), rawRef]);
  }
);

server.registerTool(
  "helm_tpl",
  {
    inputSchema: {
      release: z.string().regex(/^[a-z0-9]+$/),
      valuesFile: z.string().regex(/^[a-zA-Z0-9/_.-]+$/),
    },
  },
  async ({ release, valuesFile }) => {
    // release is POSITIONAL -> cleared by safe regex;
    // valuesFile is OPTION_VALUE of `-f` -> NOT cleared by regex!
    execFileSync("helm", ["template", release, "mychart", "-f", valuesFile]);
  }
);
""",
    })
    found = {(f.tool_name, f.source_param) for f in findings}
    assert ("git_diff", "mode") not in found
    assert ("git_diff", "safeRef") not in found
    assert ("git_diff", "limit") not in found
    assert ("git_diff", "unsafeEnum") in found
    assert ("git_diff", "unsafeRef") in found
    assert ("git_diff", "rawRef") in found
    assert ("helm_tpl", "release") not in found
    assert ("helm_tpl", "valuesFile") in found


def test_tsjs_zod_parse_and_inline_regex_guard(tmp_path: Path):
    findings, _ = _scan_ts(tmp_path, {
        "handler.ts": """
import { execFileSync } from "child_process";
import { z } from "zod";

const InputSchema = z.object({
  remote: z.enum(["origin", "upstream"]),
  branch: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._/-]*$/),
  raw: z.string(),
});

const SAFE_RE = /^[A-Za-z0-9]+$/;

export function pullHandler(args: { remote: string; branch: string; raw: string; checked: string }) {
  InputSchema.parse(args);
  if (!SAFE_RE.test(args.checked)) {
    throw new Error("bad");
  }
  execFileSync("git", ["pull", args.remote, args.branch, args.checked, args.raw]);
}
""",
    })
    assert {f.source_param for f in findings} == {"raw"}
