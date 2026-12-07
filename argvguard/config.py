"""Project configuration (`.argv-guard.yml`) and `argv-guard init` helpers (v2.1).

Zero external dependencies: includes a deterministic stdlib YAML-subset parser
(and JSON fallback) so `pip install argv-guard` stays 100% dependency-free.

Supported schema:
    ignore_paths:
      - generated/**
      - legacy/old_tool.py
    cwes:
      - CWE-88
      - CWE-78
    reachable_only: true
    check_prompts: true
    include_examples: false
    include_tests: false
    suppressions:
      - rule_id: CWE-78           # CWE ID, SARIF ruleId, or role
        file: src/shell_tool.py   # glob or relative path
        tool: run_shell           # exact or glob tool name
        reason: "Sandboxed container shell tool"   # required
        expires: "2027-06-01"     # optional YYYY-MM-DD
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
import fnmatch
import json
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Optional

from .static.base import normalize_cwes

CONFIG_FILENAMES: tuple[str, ...] = (".argv-guard.yml", ".argv-guard.yaml")

_KNOWN_TOP_KEYS: frozenset[str] = frozenset({
    "ignore_paths",
    "cwes",
    "reachable_only",
    "check_prompts",
    "include_examples",
    "include_tests",
    "suppressions",
})

_KNOWN_SUPPRESSION_KEYS: frozenset[str] = frozenset({
    "rule_id",
    "file",
    "tool",
    "reason",
    "expires",
})

# Canonical SARIF rule IDs by role (mirrors sarif_report._RULES without circular import).
_ROLE_TO_SARIF_ID: dict[str, str] = {
    "positional": "argv-guard/cwe-88/positional",
    "option_value": "argv-guard/cwe-88/option-value",
    "option_form": "argv-guard/cwe-88/option-form",
    "shell_cmd": "argv-guard/cwe-78/shell-injection",
    "path_arg": "argv-guard/cwe-22/path-traversal",
    "url_arg": "argv-guard/cwe-918/ssrf",
    "secret_leak": "argv-guard/cwe-200/secret-leak",
    "error_leak": "argv-guard/cwe-209/error-leak",
    "transport_bind": "argv-guard/cwe-306/transport-auth",
    "origin_policy": "argv-guard/cwe-346/origin-validation",
    "cors_policy": "argv-guard/cwe-942/permissive-cors",
    "sql_query": "argv-guard/cwe-89/sql-injection",
    "nosql_query": "argv-guard/cwe-943/nosql-injection",
    "prompt_poison": "argv-guard/cwe-74/tool-poisoning",
}


class ConfigError(ValueError):
    """Raised when `.argv-guard.yml` cannot be parsed or fails validation."""


@dataclass
class Suppression:
    reason: str
    rule_id: Optional[str] = None
    file: Optional[str] = None
    tool: Optional[str] = None
    expires: Optional[str] = None

    def is_expired(self, today: Optional[date] = None) -> bool:
        if not self.expires:
            return False
        ref = today or date.today()
        return date.fromisoformat(self.expires) < ref

    def matches(self, item: Any, root: Optional[Path] = None) -> bool:
        """Match against a `Finding` instance or a JSON report finding dict."""
        if isinstance(item, dict):
            cwe = str(item.get("cwe") or "")
            role = str(item.get("role") or "")
            tool_name = str(item.get("tool") or "")
            exec_site = str(item.get("exec_site") or "")
        else:
            cwe = str(getattr(item, "cwe", "") or "")
            role_obj = getattr(item, "role", "")
            role = role_obj.value if hasattr(role_obj, "value") else str(role_obj)
            tool_name = str(getattr(item, "tool_name", "") or "")
            exec_site = str(getattr(item, "exec_site", "") or "")

        if self.rule_id:
            if not _match_rule_id(self.rule_id, cwe, role):
                return False

        if self.tool:
            if not fnmatch.fnmatchcase(tool_name, self.tool):
                return False

        if self.file:
            file_part = _strip_line_suffix(exec_site)
            if not _match_file_pattern(file_part, self.file, root=root):
                return False

        return True


@dataclass
class ProjectConfig:
    source_path: Optional[Path] = None
    ignore_paths: list[str] = field(default_factory=list)
    cwes: Optional[set[str]] = None
    reachable_only: Optional[bool] = None
    check_prompts: Optional[bool] = None
    include_examples: Optional[bool] = None
    include_tests: Optional[bool] = None
    suppressions: list[Suppression] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Lightweight stdlib YAML subset parser
# ---------------------------------------------------------------------------
def _strip_comment(line: str) -> str:
    """Remove trailing `# ...` comment outside single or double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s or s in ("null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE", "yes", "Yes", "YES"):
        return True
    if s in ("false", "False", "FALSE", "no", "No", "NO"):
        return False
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        return (
            inner.replace('\\"', '"')
            .replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\\\", "\\")
        )
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline_list(inner)]
    return s


def _split_inline_list(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "," and not in_single and not in_double:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _split_kv(text: str, lineno: int) -> tuple[str, str]:
    """Split `key: value` outside quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), text[idx + 1:].strip()
    raise ConfigError(f"line {lineno}: expected 'key: value', got {text!r}")


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Parse `.argv-guard.yml` (YAML subset or JSON) into a dict without PyYAML."""
    cleaned = text.lstrip("\ufeff")
    stripped_start = cleaned.lstrip()
    if not stripped_start:
        return {}
    if stripped_start.startswith("{"):
        try:
            obj = json.loads(cleaned)
        except json.JSONDecodeError as e:
            raise ConfigError(f"invalid JSON config: {e}") from e
        if not isinstance(obj, dict):
            raise ConfigError("config root must be a mapping")
        return obj

    lines: list[tuple[int, int, str]] = []
    for lineno, raw in enumerate(cleaned.splitlines(), start=1):
        no_comment = _strip_comment(raw)
        if not no_comment.strip():
            continue
        if no_comment.strip() in ("---", "..."):
            continue
        if "\t" in raw[:len(raw) - len(raw.lstrip(" \t"))]:
            raise ConfigError(f"line {lineno}: tabs are not allowed for indentation in YAML")
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        lines.append((lineno, indent, no_comment.lstrip(" ")))

    root: dict[str, Any] = {}
    i = 0
    n = len(lines)
    while i < n:
        lineno, indent, content = lines[i]
        if indent != 0:
            raise ConfigError(f"line {lineno}: unexpected indentation at top level")
        key, val_str = _split_kv(content, lineno)
        if not key:
            raise ConfigError(f"line {lineno}: empty key")
        i += 1
        if val_str:
            root[key] = _parse_scalar(val_str)
            continue

        # Block value (list of scalars or list of dicts)
        items: list[Any] = []
        if i < n and lines[i][1] > 0:
            block_indent = lines[i][1]
            while i < n and lines[i][1] >= block_indent:
                ln, ind, txt = lines[i]
                if ind != block_indent:
                    raise ConfigError(f"line {ln}: inconsistent list indentation")
                if not (txt == "-" or txt.startswith("- ")):
                    raise ConfigError(f"line {ln}: expected list item '- ...' under '{key}'")
                rest = txt[1:].strip()
                i += 1

                # Case 1: `-` followed by indented dict fields on next lines
                if not rest:
                    obj: dict[str, Any] = {}
                    while i < n and lines[i][1] > block_indent:
                        fln, _find, ftxt = lines[i]
                        fk, fv = _split_kv(ftxt, fln)
                        obj[fk] = _parse_scalar(fv)
                        i += 1
                    items.append(obj)
                    continue

                # Case 2: `- key: value` (start of a mapping item in a list)
                is_mapping_item = False
                if ":" in rest and not (rest.startswith('"') or rest.startswith("'")):
                    try:
                        fk, fv = _split_kv(rest, ln)
                        is_mapping_item = True
                    except ConfigError:
                        is_mapping_item = False

                if is_mapping_item:
                    obj = {fk: _parse_scalar(fv)}
                    while i < n and lines[i][1] > block_indent:
                        fln, _find, ftxt = lines[i]
                        sub_k, sub_v = _split_kv(ftxt, fln)
                        obj[sub_k] = _parse_scalar(sub_v)
                        i += 1
                    items.append(obj)
                else:
                    items.append(_parse_scalar(rest))
        root[key] = items
    return root


# ---------------------------------------------------------------------------
# Discovery, validation, and matching
# ---------------------------------------------------------------------------
def discover_config(start_path: Path) -> Optional[Path]:
    """Search for `.argv-guard.yml` / `.argv-guard.yaml` from `start_path` upward."""
    cur = start_path.resolve()
    if cur.is_file():
        cur = cur.parent
    while True:
        for name in CONFIG_FILENAMES:
            candidate = cur / name
            if candidate.is_file():
                return candidate
        # Stop walking at repository root
        if (cur / ".git").exists():
            return None
        parent = cur.parent
        if parent == cur:
            return None
        cur = parent


def _require_bool(val: Any, key: str) -> bool:
    if not isinstance(val, bool):
        raise ConfigError(f"'{key}' must be a boolean (true/false), got {val!r}")
    return val


def load_config(path: Path) -> ProjectConfig:
    """Read, parse, and validate a `.argv-guard.yml` file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError(f"cannot read config {path}: {e}") from e

    raw = parse_yaml_subset(text)
    unknown = sorted(set(raw.keys()) - _KNOWN_TOP_KEYS)
    if unknown:
        raise ConfigError(
            f"{path}: unknown config key(s): {', '.join(unknown)} "
            f"(supported: {', '.join(sorted(_KNOWN_TOP_KEYS))})"
        )

    cfg = ProjectConfig(source_path=path)

    if "ignore_paths" in raw and raw["ignore_paths"] is not None:
        val = raw["ignore_paths"]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ConfigError(f"{path}: 'ignore_paths' must be a list of path/glob strings")
        cfg.ignore_paths = [x.strip() for x in val if x.strip()]

    if "cwes" in raw and raw["cwes"] is not None:
        val = raw["cwes"]
        if isinstance(val, str):
            val = [val]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ConfigError(f"{path}: 'cwes' must be a list of CWE identifiers")
        try:
            cfg.cwes = normalize_cwes(val)
        except ValueError as e:
            raise ConfigError(f"{path}: {e}") from e

    for bkey in ("reachable_only", "check_prompts", "include_examples", "include_tests"):
        if bkey in raw and raw[bkey] is not None:
            setattr(cfg, bkey, _require_bool(raw[bkey], bkey))

    if "suppressions" in raw and raw["suppressions"] is not None:
        raw_sups = raw["suppressions"]
        if not isinstance(raw_sups, list):
            raise ConfigError(f"{path}: 'suppressions' must be a list of suppression entries")
        for idx, entry in enumerate(raw_sups, start=1):
            if not isinstance(entry, dict):
                raise ConfigError(f"{path}: suppression #{idx} must be a mapping")
            bad_keys = sorted(set(entry.keys()) - _KNOWN_SUPPRESSION_KEYS)
            if bad_keys:
                raise ConfigError(
                    f"{path}: suppression #{idx} has unknown key(s): {', '.join(bad_keys)}"
                )
            reason = entry.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                raise ConfigError(
                    f"{path}: suppression #{idx} requires a non-empty 'reason'"
                )
            rule_id = str(entry["rule_id"]).strip() if entry.get("rule_id") is not None else None
            file_pat = str(entry["file"]).strip() if entry.get("file") is not None else None
            tool_pat = str(entry["tool"]).strip() if entry.get("tool") is not None else None
            if not (rule_id or file_pat or tool_pat):
                raise ConfigError(
                    f"{path}: suppression #{idx} must specify at least one of 'rule_id', 'file', or 'tool'"
                )
            expires = entry.get("expires")
            if expires is not None:
                exp_str = str(expires).strip()
                try:
                    date.fromisoformat(exp_str)
                except ValueError as e:
                    raise ConfigError(
                        f"{path}: suppression #{idx} 'expires' must be YYYY-MM-DD, got {exp_str!r}"
                    ) from e
                expires = exp_str
            cfg.suppressions.append(Suppression(
                reason=reason.strip(),
                rule_id=rule_id or None,
                file=file_pat or None,
                tool=tool_pat or None,
                expires=expires,
            ))

    return cfg


def _strip_line_suffix(exec_site: str) -> str:
    """Strip `:LINE` from `path/to/file.py:42`."""
    if ":" in exec_site:
        head, tail = exec_site.rsplit(":", 1)
        if tail.isdigit():
            return head
    return exec_site


def _match_rule_id(pattern: str, cwe: str, role: str) -> bool:
    p = pattern.strip().lower()
    cwe_l = cwe.strip().lower()
    role_l = role.strip().lower()
    sarif_id = _ROLE_TO_SARIF_ID.get(role_l, "").lower()
    if p == cwe_l or (p.isdigit() and f"cwe-{p}" == cwe_l):
        return True
    if p == role_l:
        return True
    if sarif_id and fnmatch.fnmatchcase(sarif_id, p):
        return True
    return fnmatch.fnmatchcase(cwe_l, p)


def _match_file_pattern(file_path: str, pattern: str, root: Optional[Path] = None) -> bool:
    pat = pattern.replace("\\", "/").lstrip("./")
    p = Path(file_path)
    candidates: list[str] = [p.as_posix().lstrip("./")]
    if root is not None:
        try:
            base = root.resolve()
            if base.is_file():
                base = base.parent
            rel = p.resolve().relative_to(base).as_posix()
            candidates.insert(0, rel)
        except (OSError, ValueError):
            pass
    for c in candidates:
        if c == pat or fnmatch.fnmatchcase(c, pat):
            return True
        if c.endswith("/" + pat):
            return True
        try:
            if PurePosixPath(c).match(pat):
                return True
        except ValueError:
            pass
    return False


def matches_ignore_path(rel_path: Path, patterns: list[str]) -> bool:
    """Return True if `rel_path` matches any glob pattern in `ignore_paths`."""
    if not patterns:
        return False
    rel_posix = rel_path.as_posix().lstrip("./")
    posix_obj = PurePosixPath(rel_posix)
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat.endswith("/"):
            prefix = pat.rstrip("/")
            if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return True
            continue
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatchcase(rel_posix, pat):
            return True
        try:
            if posix_obj.match(pat):
                return True
        except ValueError:
            pass
    return False


def apply_suppressions(
    items: list[Any],
    suppressions: list[Suppression],
    *,
    root: Optional[Path] = None,
    warn: Callable[[str], None] = lambda _m: None,
    today: Optional[date] = None,
) -> tuple[list[Any], list[dict[str, Any]]]:
    """Filter `items` (Finding objects or JSON finding dicts) using active suppressions.

    Returns `(kept, suppressed_records)`. Expired suppressions do NOT suppress
    findings and emit a warning once via `warn`.
    """
    if not suppressions:
        return list(items), []

    active: list[Suppression] = []
    for sup in suppressions:
        if sup.is_expired(today=today):
            target = ", ".join(
                f"{k}={v}"
                for k, v in (("rule_id", sup.rule_id), ("file", sup.file), ("tool", sup.tool))
                if v
            )
            warn(f"argv-guard: suppression expired on {sup.expires} ({target}): {sup.reason}")
        else:
            active.append(sup)

    if not active:
        return list(items), []

    kept: list[Any] = []
    suppressed: list[dict[str, Any]] = []
    for item in items:
        matched_sup: Optional[Suppression] = None
        for sup in active:
            if sup.matches(item, root=root):
                matched_sup = sup
                break
        if matched_sup is None:
            kept.append(item)
        else:
            if isinstance(item, dict):
                rec = {
                    "cwe": item.get("cwe"),
                    "tool": item.get("tool"),
                    "exec_site": item.get("exec_site"),
                    "role": item.get("role"),
                    "reason": matched_sup.reason,
                    "expires": matched_sup.expires,
                }
            else:
                rec = {
                    "cwe": item.cwe,
                    "tool": item.tool_name,
                    "exec_site": item.exec_site,
                    "role": item.role.value,
                    "reason": matched_sup.reason,
                    "expires": matched_sup.expires,
                }
            suppressed.append(rec)
    return kept, suppressed


# ---------------------------------------------------------------------------
# `argv-guard init` scaffolding helpers
# ---------------------------------------------------------------------------
_LANG_EXTS: dict[str, tuple[str, ...]] = {
    "python": (".py",),
    "typescript": (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"),
    "go": (".go",),
    "rust": (".rs",),
    "csharp": (".cs",),
    "java": (".java", ".kt"),
}
_INIT_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".tox",
    "dist", "build", "vendor", "_vendor", "target", "bin", "obj",
})


def detect_repo_languages(root: Path) -> list[str]:
    """Detect which supported languages (python, typescript, go, rust, csharp, java) exist in `root`."""
    found: set[str] = set()
    if root.is_dir():
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            try:
                rel = p.relative_to(root)
            except ValueError:
                continue
            if any(part in _INIT_SKIP_DIRS for part in rel.parts[:-1]):
                continue
            suf = p.suffix.lower()
            for lang, exts in _LANG_EXTS.items():
                if suf in exts:
                    found.add(lang)
            if len(found) == len(_LANG_EXTS):
                break
    order = ("python", "typescript", "go", "rust")
    return [lang for lang in order if lang in found]


def render_init_config(languages: list[str]) -> str:
    """Generate a ready-to-use `.argv-guard.yml` tailored to detected languages."""
    lang_comment = ", ".join(languages) if languages else "python, typescript, go, rust"
    ignore_lines = ["  - docs/**"]
    if "python" in languages:
        ignore_lines.append("  - migrations/**")
    if "typescript" in languages:
        ignore_lines.append("  - generated/**")
    if "go" in languages:
        ignore_lines.append("  - '**/*_gen.go'")
    if "rust" in languages:
        ignore_lines.append("  - benches/**")

    ignores_yaml = "\n".join(ignore_lines)
    return (
        f"# argv-guard project configuration (detected languages: {lang_comment})\n"
        "# Docs: https://github.com/vldvr/argv-guard-mcp\n\n"
        "# Only report findings reachable from MCP tool entry points\n"
        "reachable_only: true\n\n"
        "# Check MCP tool docstrings and schemas for tool poisoning (CWE-74)\n"
        "check_prompts: true\n\n"
        "# Keep examples/samples/demo directories out of transport checks (CWE-346/306)\n"
        "include_examples: false\n\n"
        "# Paths or globs excluded from scanning\n"
        "ignore_paths:\n"
        f"{ignores_yaml}\n\n"
        "# Optional: limit scan to specific CWEs (omit to run all 12 CWE classes)\n"
        "# cwes:\n"
        "#   - CWE-88\n"
        "#   - CWE-78\n"
        "#   - CWE-22\n"
        "#   - CWE-918\n\n"
        "# Documented suppressions (every entry requires a 'reason'; optional 'expires: YYYY-MM-DD')\n"
        "# suppressions:\n"
        "#   - rule_id: CWE-78\n"
        "#     file: src/shell_tool.py\n"
        "#     tool: run_shell\n"
        '#     reason: "Intentional sandboxed shell tool"\n'
        '#     expires: "2027-06-01"\n'
    )


def render_pre_commit_snippet(version: str = "v2.0.0") -> str:
    """Generate a `.pre-commit-config.yaml` snippet for argv-guard."""
    tag = version if version.startswith("v") else f"v{version}"
    return (
        "repos:\n"
        "  - repo: https://github.com/vldvr/argv-guard-mcp\n"
        f"    rev: {tag}\n"
        "    hooks:\n"
        "      - id: argv-guard-scan\n"
        "        args: [--reachable-only, --check-prompts, --strict]\n"
    )
