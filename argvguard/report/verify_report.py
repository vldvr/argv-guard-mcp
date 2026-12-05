"""Diff reporters for `argv-guard verify-fix` (text, markdown, json)."""
from __future__ import annotations

import json
from pathlib import Path


def _key_dict(k: tuple) -> dict:
    tool, param, binary, sub, role = k
    return {
        "tool": tool,
        "param": param,
        "binary": binary,
        "subcommand": sub,
        "role": role,
    }


def _keyline(k: tuple) -> str:
    tool, param, binary, sub, role = k
    return f"{tool}  param '{param}'  [{binary}{'/' + sub if sub else ''}, {role}]"


def _refactor_suffix(refactors: dict, k: tuple) -> str:
    info = refactors.get(k)
    if not info:
        return ""
    return f" (matched after refactor: {info['note']})"


def _verdict_label(r: dict) -> str:
    if r["remaining"] or r["unproven"] or r["vanished"] or r["new"] or r["bfail"] or r["afail"]:
        return "FAIL"
    return "PASS"


def render_text(r: dict, before: Path, after: Path) -> str:
    bf_n, af_n = r["before_findings"], r["after_findings"]
    before_keys = r["before_keys"]
    fixed, remaining, review, unproven, vanished, new = (
        r["fixed"], r["remaining"], r["review"], r["unproven"], r["vanished"], r["new"]
    )
    refactors = r.get("matched_refactors") or {}
    verdict = _verdict_label(r)

    out = [
        f"argv-guard verify-fix [{verdict}]",
        f"  before : {before}  ->  {bf_n} finding(s), {len(before_keys)} distinct vuln key(s)",
        f"  after  : {after}  ->  {af_n} finding(s)",
        f"  summary: fixed={len(fixed)} remaining={len(remaining)} unproven={len(unproven)} "
        f"review={len(review)} vanished={len(vanished)} new={len(new)}",
        "",
        f"FIXED ({len(fixed)}): cleared — the guard covers the KB-listed flags",
    ]
    for k, reason in fixed:
        out.append(f"  ✓ {_keyline(k)}{_refactor_suffix(refactors, k)}")
        out.append(f"      {reason}")

    out.append("")
    out.append(f"REMAINING ({len(remaining)}): findings still present after the change")
    for k, f in remaining:
        out.append(
            f"  ✗ {_keyline(k)}{_refactor_suffix(refactors, k)}  -> "
            f"still injectable: {', '.join(f.dangerous_options)} ({f.effect.value})"
        )

    out.append("")
    out.append(f"UNPROVEN ({len(unproven)}): routed through a wrapper argv-guard could not read — unverified")
    for k, f in unproven:
        note = next((m.detail for m in f.mitigations_seen if m.kind == "wrapper_unproven"), "")
        out.append(
            f"  ? {_keyline(k)}{_refactor_suffix(refactors, k)}  -> "
            f"{', '.join(f.dangerous_options)}: {note}"
        )

    out.append("")
    out.append(f"RESIDUAL / REVIEW ({len(review)}): low-confidence, needs a human — not a CVE claim")
    for k, f in review:
        note = next(
            (m.detail for m in f.mitigations_seen
             if m.kind in ("residual_subcommand_unresolved", "wrapper_unproven")),
            "",
        )
        out.append(
            f"  ? {_keyline(k)}{_refactor_suffix(refactors, k)}  -> "
            f"{', '.join(f.dangerous_options)}: {note}"
        )

    out.append("")
    out.append(f"VANISHED ({len(vanished)}): no candidate seen in 'after' — site moved/removed, NOT verified safe")
    for k in vanished:
        out.append(f"  · {_keyline(k)}")

    if new:
        out.append("")
        out.append(f"NEW ({len(new)}): regressions introduced by the fix")
        for k, f in new:
            out.append(f"  ! {_keyline(k)}  -> {', '.join(f.dangerous_options)} ({f.effect.value})")

    return "\n".join(out)


def render_markdown(r: dict, before: Path, after: Path) -> str:
    fixed, remaining, review, unproven, vanished, new = (
        r["fixed"], r["remaining"], r["review"], r["unproven"], r["vanished"], r["new"]
    )
    refactors = r.get("matched_refactors") or {}
    verdict = _verdict_label(r)

    lines = [
        f"## argv-guard verify-fix: `{verdict}`",
        "",
        f"- **Before:** `{before}` ({r['before_findings']} findings, {len(r['before_keys'])} distinct keys)",
        f"- **After:** `{after}` ({r['after_findings']} findings)",
        "",
        "| Bucket | Count | Meaning |",
        "| --- | ---: | --- |",
        f"| Fixed | `{len(fixed)}` | Proven safe by guard / separator / schema |",
        f"| Remaining | `{len(remaining)}` | Still injectable after the change |",
        f"| Unproven | `{len(unproven)}` | Wrapper policy unreadable — unverified |",
        f"| Review | `{len(review)}` | Low-confidence residual needing human check |",
        f"| Vanished | `{len(vanished)}` | Site disappeared — not proven safe |",
        f"| New | `{len(new)}` | Regressions introduced by the change |",
    ]

    def _fmt_key(k: tuple) -> str:
        tool, param, binary, sub, role = k
        cmd = f"{binary}/{sub}" if sub else binary
        return f"`{tool}` (`{param}`) → `{cmd}` ({role})"

    if fixed:
        lines.extend(["", "### Fixed"])
        for k, reason in fixed:
            lines.append(f"- **FIXED** {_fmt_key(k)}{_refactor_suffix(refactors, k)} — {reason}")

    if remaining:
        lines.extend(["", "### Remaining"])
        for k, f in remaining:
            opts = ", ".join(f"`{o}`" for o in f.dangerous_options[:6])
            lines.append(
                f"- **REMAINING** {_fmt_key(k)}{_refactor_suffix(refactors, k)} — "
                f"{opts} (`{f.effect.value}`)"
            )

    if unproven:
        lines.extend(["", "### Unproven"])
        for k, f in unproven:
            note = next((m.detail for m in f.mitigations_seen if m.kind == "wrapper_unproven"), "")
            lines.append(f"- **UNPROVEN** {_fmt_key(k)}{_refactor_suffix(refactors, k)} — {note}")

    if review:
        lines.extend(["", "### Residual / Review"])
        for k, f in review:
            note = next(
                (m.detail for m in f.mitigations_seen
                 if m.kind in ("residual_subcommand_unresolved", "wrapper_unproven")),
                "",
            )
            lines.append(f"- **REVIEW** {_fmt_key(k)}{_refactor_suffix(refactors, k)} — {note}")

    if vanished:
        lines.extend(["", "### Vanished"])
        for k in vanished:
            lines.append(f"- **VANISHED** {_fmt_key(k)}")

    if new:
        lines.extend(["", "### New Regressions"])
        for k, f in new:
            opts = ", ".join(f"`{o}`" for o in f.dangerous_options[:6])
            lines.append(f"- **NEW** {_fmt_key(k)} — {opts} (`{f.effect.value}`)")

    return "\n".join(lines)


def render_json(r: dict, before: Path, after: Path) -> str:
    refactors = r.get("matched_refactors") or {}

    def _entry_finding(k, f, note_kinds=()):
        item = {
            "key": _key_dict(k),
            "dangerous_options": list(f.dangerous_options),
            "effect": f.effect.value,
            "severity": f.severity,
            "exec_site": f.exec_site,
        }
        if note_kinds:
            item["note"] = next((m.detail for m in f.mitigations_seen if m.kind in note_kinds), "")
        if k in refactors:
            item["refactor_match"] = {
                "after_key": _key_dict(refactors[k]["after_key"]),
                "tier": refactors[k]["tier"],
                "note": refactors[k]["note"],
            }
        return item

    fixed_out = []
    for k, reason in r["fixed"]:
        item = {"key": _key_dict(k), "reason": reason}
        if k in refactors:
            item["refactor_match"] = {
                "after_key": _key_dict(refactors[k]["after_key"]),
                "tier": refactors[k]["tier"],
                "note": refactors[k]["note"],
            }
        fixed_out.append(item)

    payload = {
        "verdict": _verdict_label(r),
        "before": str(before),
        "after": str(after),
        "summary": {
            "before_findings": r["before_findings"],
            "after_findings": r["after_findings"],
            "before_keys": len(r["before_keys"]),
            "fixed": len(r["fixed"]),
            "remaining": len(r["remaining"]),
            "unproven": len(r["unproven"]),
            "review": len(r["review"]),
            "vanished": len(r["vanished"]),
            "new": len(r["new"]),
            "before_failed_files": r["bfail"],
            "after_failed_files": r["afail"],
        },
        "fixed": fixed_out,
        "remaining": [_entry_finding(k, f) for k, f in r["remaining"]],
        "unproven": [_entry_finding(k, f, ("wrapper_unproven",)) for k, f in r["unproven"]],
        "review": [
            _entry_finding(k, f, ("residual_subcommand_unresolved", "wrapper_unproven"))
            for k, f in r["review"]
        ],
        "vanished": [{"key": _key_dict(k)} for k in r["vanished"]],
        "new": [_entry_finding(k, f) for k, f in r["new"]],
    }
    return json.dumps(payload, indent=2)
