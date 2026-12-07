"""v4.0: Dynamic SVG security badge generator (`argv-guard badge` and Security Index v2).

Produces crisp, self-contained, shields.io-style SVG badges (zero external
dependencies) for MCP server READMEs and the Public MCP Security Index.
"""
from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Optional

GRADE_COLORS: dict[str, str] = {
    "A": "#22c55e",   # green
    "B": "#84cc16",   # lime
    "C": "#eab308",   # amber
    "D": "#f97316",   # orange
    "F": "#ef4444",   # red
    "UNKNOWN": "#64748b",
}


def _text_width(text: str) -> int:
    """Approximate pixel width for Verdana 11px bold/regular text."""
    return max(32, int(len(text) * 6.8 + 14))


def render_svg_badge(
    label: str = "argv-guard",
    value: str = "Grade A",
    *,
    color: Optional[str] = None,
    grade: Optional[str] = None,
) -> str:
    """Render a crisp, accessible flat SVG badge."""
    g_key = (grade or "").strip().upper()
    fill = color or GRADE_COLORS.get(g_key, GRADE_COLORS["UNKNOWN"])

    l_txt = escape(label)
    v_txt = escape(value)
    l_w = _text_width(label)
    v_w = _text_width(value)
    total_w = l_w + v_w
    l_x = l_w / 2.0
    v_x = l_w + (v_w / 2.0)
    aria = escape(f"{label}: {value}")

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" aria-label="{aria}">\n'
        f"  <title>{aria}</title>\n"
        f'  <linearGradient id="s" x2="0" y2="100%">\n'
        f'    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\n'
        f'    <stop offset="1" stop-opacity=".1"/>\n'
        f"  </linearGradient>\n"
        f'  <clipPath id="r">\n'
        f'    <rect width="{total_w}" height="20" rx="3" fill="#fff"/>\n'
        f"  </clipPath>\n"
        f'  <g clip-path="url(#r)">\n'
        f'    <rect width="{l_w}" height="20" fill="#1e293b"/>\n'
        f'    <rect x="{l_w}" width="{v_w}" height="20" fill="{escape(fill)}"/>\n'
        f'    <rect width="{total_w}" height="20" fill="url(#s)"/>\n'
        f"  </g>\n"
        f'  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
        f'text-rendering="geometricPrecision" font-size="11">\n'
        f'    <text x="{l_x:.1f}" y="15" fill="#010101" fill-opacity=".3">{l_txt}</text>\n'
        f'    <text x="{l_x:.1f}" y="14" fill="#fff">{l_txt}</text>\n'
        f'    <text x="{v_x:.1f}" y="15" fill="#010101" fill-opacity=".3">{v_txt}</text>\n'
        f'    <text x="{v_x:.1f}" y="14" fill="#fff" font-weight="bold">{v_txt}</text>\n'
        f"  </g>\n"
        f"</svg>\n"
    )


def render_grade_badge(
    grade: str,
    *,
    label: str = "argv-guard",
    findings: Optional[int] = None,
) -> str:
    """Render a badge for a Blast Radius / Security Index grade (`A`..`F`)."""
    g = (grade or "UNKNOWN").strip().upper()
    if findings is not None and findings > 0:
        val = f"Grade {g} ({findings} finding{'s' if findings != 1 else ''})"
    elif g in GRADE_COLORS and g != "UNKNOWN":
        val = f"Grade {g}"
    else:
        val = "Unscanned"
    return render_svg_badge(label=label, value=val, grade=g)


def write_grade_badge(
    out_path: Path,
    grade: str,
    *,
    label: str = "argv-guard",
    findings: Optional[int] = None,
) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_grade_badge(grade, label=label, findings=findings), encoding="utf-8")
    return out_path
