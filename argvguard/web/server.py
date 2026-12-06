"""A tiny stdlib-only web UI for argv-guard.

Binds to 127.0.0.1 and reuses the exact scan/verify-fix pipeline the CLI uses, so
the UI can never disagree with `argv-guard scan`. No third-party deps, no CORS,
no outbound network. Three JSON endpoints feed one static page:

    GET  /                reads argvguard/web/index.html
    GET  /api/kb          the live knowledge base (read from kb/data/*.json)
    POST /api/scan        {"path": "..."}            -> scan_tree + json_report
    POST /api/verify-fix  {"before": "...", "after": "..."}

Everything the endpoints return is derived from the real analyzer; the page only
renders it (and escapes it). Paths are resolved on the same machine the server
runs on, which is the user's own box (localhost only).

The server binds loopback-only, which is the off-box boundary. The single exception
is a container, where ARGVGUARD_ALLOW_NONLOOPBACK=1 (set by the Docker image) lets
it bind 0.0.0.0 so a loopback host port-mapping (`-p 127.0.0.1:8765:8765`) can reach
it. A non-loopback bind is not a trusted boundary by itself, so it also requires a
per-start access token (printed at startup; carried in the ?token= query or the
X-Argvguard-Token header on every request, including the page). The image further
sets ARGVGUARD_SCAN_ROOT to confine scanned paths to the mounted tree. The Host
guard stays on as defense-in-depth; it is not the boundary, since the Host header
is client-controlled.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import secrets
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlsplit

# A scan/verify-fix body is a path string or two; a real request is bytes. Cap it
# so a bogus Content-Length cannot make the server allocate or block on a read.
_MAX_BODY = 1 << 20  # 1 MiB

from .. import kb
from ..cli import scan_tree, verify_fix
from ..dynamic import DynamicConfig, verify_findings
from ..model import Effect, Finding
from ..report import json_report
from ..static.base import SUPPORTED_CWES, normalize_cwes

HERE = Path(__file__).parent
INDEX = HERE / "index.html"

# loopback only: the endpoints read arbitrary local paths, so the server must
# never be reachable off this machine (and Host must be loopback too, to blunt
# DNS-rebinding from a page in the user's browser).

# example paths the Scan view offers; the UI shows only the ones that exist in
# the server's cwd, so an installed `argv-guard ui` run elsewhere does not open
# on a dead path.
_EXAMPLE_PATHS = [
    "tests/fixtures/vuln_git_server.py",
    "tests/fixtures",
    "tests",
    "argvguard",
]


def _is_loopback(host: str) -> bool:
    """True only for real loopback literals (127.0.0.0/8, ::1) or 'localhost'.
    A bare prefix test like startswith('127.') would also pass a hostname such as
    '127.evil.com' that resolves to an attacker IP, which is the DNS-rebinding
    vector this guards against; parsing as an IP closes that."""
    h = host.strip().rstrip(".").lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _scan_roots_from_env() -> Optional[list[Path]]:
    """Parse ARGVGUARD_SCAN_ROOT (os.pathsep-separated) into resolved roots, or
    None when unset. When set, scan/verify-fix refuse any path outside these roots
    -- the container image sets it so a reachable endpoint can only read the
    mounted scan tree and the tool's own source, never the rest of the fs."""
    raw = os.environ.get("ARGVGUARD_SCAN_ROOT")
    if not raw:
        return None
    roots = [Path(p).expanduser().resolve() for p in raw.split(os.pathsep) if p.strip()]
    return roots or None


def _within_roots(p: Path, roots: Optional[list[Path]]) -> bool:
    if not roots:
        return True
    rp = p.expanduser().resolve()
    return any(rp == r or rp.is_relative_to(r) for r in roots)


def _roots_error(roots: list[Path]) -> dict:
    return {"error": "path is outside the allowed root(s): "
                     + ", ".join(str(r) for r in roots)}


def _host_is_loopback(hostheader: Optional[str]) -> bool:
    if not hostheader:
        # curl/no-Host. The real off-box boundary is the loopback bind (or, in a
        # container, the loopback host port-mapping), not this header check, which
        # is only defense-in-depth against DNS-rebinding from a browser page.
        return True
    h = hostheader.strip()
    if h.startswith("["):  # [::1]:port
        h = h[1:].split("]")[0]
    elif h.count(":") == 1:  # host:port (but not a bare IPv6 literal)
        h = h.rsplit(":", 1)[0]
    return _is_loopback(h)

# Order used for legends / sorting in the UI; mirrors model.EFFECT_RANK.
_EFFECT_ORDER = [
    Effect.CODE_EXEC.value,
    Effect.FILE_WRITE.value,
    Effect.SSRF.value,
    Effect.FILE_READ.value,
    Effect.INFO_LEAK.value,
    Effect.CONFIG_OVERRIDE.value,
]
_CWE_ORDER = [
    "CWE-88", "CWE-78", "CWE-22", "CWE-918", "CWE-200", "CWE-209",
    "CWE-306", "CWE-346", "CWE-942", "CWE-89", "CWE-943",
]


# --------------------------------------------------------------------------- KB

def _kb_payload() -> dict:
    """Read every kb/data/*.json live and shape it for the reference view, plus
    aggregate stats. Reading the files (not the cached BinarySpec) keeps the
    notes/forms verbatim, so the page shows exactly what ships."""
    binaries = []
    total_options = 0
    total_subcommands = 0
    effect_counts: dict[str, int] = {e: 0 for e in _EFFECT_ORDER}

    for f in sorted(kb.DATA_DIR.glob("*.json")):
        raw = json.loads(f.read_text())
        subs = []
        for name, spec in raw.get("subcommands", {}).items():
            opts = spec.get("dangerous_options", [])
            total_options += len(opts)
            for o in opts:
                effect_counts[o["effect"]] = effect_counts.get(o["effect"], 0) + 1
            subs.append({"name": name, "options": opts})
            total_subcommands += 1
        globals_ = raw.get("global_tricks", [])
        total_options += len(globals_)
        for o in globals_:
            effect_counts[o["effect"]] = effect_counts.get(o["effect"], 0) + 1
        binaries.append({
            "binary": raw["binary"],
            "aliases": raw.get("aliases", [raw["binary"]]),
            "separators": raw.get("separators", []),
            "separator_fix": raw.get("separator_fix"),
            "separator_note": raw.get("separator_note", ""),
            "management_commands": raw.get("management_commands", []),
            "subcommands": subs,
            "global_tricks": globals_,
        })

    return {
        "binaries": binaries,
        "effect_order": _EFFECT_ORDER,
        "stats": {
            "binaries": len(binaries),
            "options": total_options,
            "subcommands": total_subcommands,
            "effects": effect_counts,
        },
    }


# ------------------------------------------------------------------------- scan

def _relativize(exec_site: str, root: Path) -> str:
    """exec_site is 'absolute/path:line'; show it relative to the scan root so
    the user's home directory never leaks into the report."""
    file, sep, line = exec_site.rpartition(":")
    if not sep:
        file, line = exec_site, ""
    base = root if root.is_dir() else root.parent
    try:
        rel = os.path.relpath(file, base)
    except ValueError:
        rel = file
    return f"{rel}:{line}" if line else rel


def _parse_cwe_param(raw) -> Optional[set[str]]:
    if raw is None or raw == "" or raw == []:
        return None
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list):
        items = [str(x) for x in raw if str(x).strip()]
    else:
        raise ValueError("cwes must be a string or list of CWE IDs")
    return normalize_cwes(items) if items else None


def _scan_payload(
    path: str,
    roots: Optional[list[Path]] = None,
    cwes: Optional[set[str]] = None,
    reachable_only: bool = False,
    verify_dynamic: bool = False,
) -> dict:
    root = Path(path).expanduser()
    if not _within_roots(root, roots):
        return _roots_error(roots)
    if not root.exists():
        return {"error": f"path not found: {path}"}

    warnings: list[str] = []
    findings, cands, analyzed, failed = scan_tree(
        root,
        warn=warnings.append,
        reachable_only=reachable_only,
        cwes=cwes,
    )
    dynamic_map = None
    if verify_dynamic:
        dynamic_map = verify_findings(findings, config=DynamicConfig(sandbox="local"))
    report = json_report.build_report(
        cands, analyzed, failed, root=str(root),
        reachable_only=reachable_only, cwes=cwes,
        dynamic_map=dynamic_map,
    )
    for fnd in report["findings"]:
        fnd["exec_site"] = _relativize(fnd["exec_site"], root)

    # severity tally for the summary strip (never collapse incomplete to clean)
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for fnd in report["findings"]:
        sev[fnd["severity"]] = sev.get(fnd["severity"], 0) + 1
    report["severity_counts"] = sev
    report["warnings"] = warnings
    report["scanned_path"] = str(root)
    report["selected_cwes"] = sorted(cwes) if cwes else list(_CWE_ORDER)
    report["supported_cwes"] = list(_CWE_ORDER)
    report["reachable_only"] = bool(reachable_only)
    report["verify_dynamic"] = bool(verify_dynamic)
    return report


# ------------------------------------------------------------------- verify-fix

def _key_dict(key: tuple) -> dict:
    tool, param, binary, sub, role = key
    return {"tool": tool, "param": param, "binary": binary,
            "subcommand": sub, "role": role}


def _finding_brief(f: Finding, want_kind: Optional[tuple] = None) -> dict:
    note = ""
    if want_kind:
        note = next((m.detail for m in f.mitigations_seen if m.kind in want_kind), "")
    return {
        "cwe": f.cwe,
        "dangerous_options": list(f.dangerous_options),
        "effect": f.effect.value,
        "note": note,
    }


def _verify_payload(
    before: str,
    after: str,
    roots: Optional[list[Path]] = None,
    cwes: Optional[set[str]] = None,
    reachable_only: bool = False,
) -> dict:
    bpath, apath = Path(before).expanduser(), Path(after).expanduser()
    for p in (bpath, apath):
        if not _within_roots(p, roots):
            return _roots_error(roots)
    for label, p in (("before", bpath), ("after", apath)):
        if not p.exists():
            return {"error": f"{label} path not found: {p}"}

    warnings: list[str] = []
    r = verify_fix(
        bpath, apath,
        warn=warnings.append,
        reachable_only=reachable_only,
        cwes=cwes,
    )

    def pair(items, kinds=None):
        return [{"key": _key_dict(k), **_finding_brief(f, kinds)} for k, f in items]

    return {
        "before_findings": r["before_findings"],
        "after_findings": r["after_findings"],
        "before_keys": len(r["before_keys"]),
        "fixed": [{"key": _key_dict(k), "reason": reason} for k, reason in r["fixed"]],
        "remaining": pair(r["remaining"]),
        "unproven": pair(r["unproven"], ("wrapper_unproven",)),
        "review": pair(r["review"], ("residual_subcommand_unresolved", "wrapper_unproven")),
        "vanished": [{"key": _key_dict(k)} for k in r["vanished"]],
        "new": pair(r["new"]),
        "bfail": r["bfail"],
        "afail": r["afail"],
        "warnings": warnings,
        "before_path": str(bpath),
        "after_path": str(apath),
        "selected_cwes": sorted(cwes) if cwes else list(_CWE_ORDER),
        "reachable_only": bool(reachable_only),
    }


def _env_payload() -> dict:
    """The server's cwd and which example paths exist there, so the UI can offer
    real chips (and skip the auto-scan) wherever it was launched."""
    cwd = Path.cwd()
    return {
        "cwd": str(cwd),
        "mounted_project": "/scan" if Path("/scan") in (_scan_roots_from_env() or []) else None,
        "examples": [{"path": p, "exists": (cwd / p).exists()} for p in _EXAMPLE_PATHS],
        "supported_cwes": list(_CWE_ORDER),
    }


# ----------------------------------------------------------------------- server

class _Handler(BaseHTTPRequestHandler):
    server_version = "argv-guard-ui"

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # defensive: this UI never embeds remote content and makes no requests
        self.send_header("Content-Security-Policy",
                         "default-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: dict, code: int = 200) -> None:
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    def _read_body(self) -> Optional[dict]:
        """Return the parsed JSON body, or None after sending an error response for
        a missing/negative/oversized/non-numeric Content-Length (callers return on
        None). A negative length would make rfile.read(-1) block forever."""
        raw = self.headers.get("Content-Length")
        try:
            length = int(raw) if raw else 0
        except ValueError:
            self._json({"error": "bad Content-Length"}, 400)
            return None
        if length < 0:
            self._json({"error": "bad Content-Length"}, 400)
            return None
        if length > _MAX_BODY:
            self._json({"error": "request body too large"}, 413)
            return None
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return {}

    def _token_ok(self) -> bool:
        """True when no token is required, or the request carries the right one.
        Accepted in the X-Argvguard-Token header or a ?token= query param (so the
        tokenised URL opens the page and the page's fetches then carry the header).
        Constant-time compare; the token is never embedded in the served page."""
        token = getattr(self.server, "access_token", None)
        if not token:
            return True
        supplied = self.headers.get("X-Argvguard-Token")
        if not supplied:
            vals = parse_qs(urlsplit(self.path).query).get("token")
            supplied = vals[0] if vals else None
        if not supplied:
            return False
        # Compare bytes: compare_digest on str raises TypeError for a non-ASCII
        # token, which an unauthenticated client could otherwise use to spam the
        # log with tracebacks. Encoding both sides keeps it a constant-time 401.
        return hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))

    def _guard(self) -> bool:
        if not _host_is_loopback(self.headers.get("Host")):
            self._json({"error": "non-loopback Host refused"}, 403)
            return False
        if not self._token_ok():
            if urlsplit(self.path).path in ("/", "/index.html"):
                self._send(401,
                           b"<!doctype html><meta charset=utf-8><title>argv-guard</title>"
                           b"<body style='font:14px system-ui,sans-serif;max-width:40rem;"
                           b"margin:3rem auto;padding:0 1rem'><h1>Access token required</h1>"
                           b"<p>This argv-guard UI is bound to a non-loopback address, so it "
                           b"requires the access token printed in its log at startup "
                           b"(<code>docker compose logs ui</code>). Open the full "
                           b"<code>/?token=&hellip;</code> URL from there.</p>",
                           "text/html; charset=utf-8")
            else:
                self._json({"error": "access token required or invalid"}, 401)
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        if not self._guard():
            return
        path = urlsplit(self.path).path  # drop ?token=... before routing
        if path in ("/", "/index.html"):
            try:
                self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
            except OSError:
                self._json({"error": "index.html missing"}, 500)
            return
        if path == "/api/kb":
            self._json(_kb_payload())
            return
        if path == "/api/env":
            self._json(_env_payload())
            return
        self._json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        if not self._guard():
            return
        path = urlsplit(self.path).path
        # reject non-JSON POSTs: closes simple-form cross-site POSTs
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if ctype != "application/json":
            self._json({"error": "Content-Type must be application/json"}, 415)
            return
        body = self._read_body()
        if body is None:
            return  # _read_body already sent the error
        roots = getattr(self.server, "scan_roots", None)
        if path == "/api/scan":
            spath = (body.get("path") or "").strip()
            if not spath:
                self._json({"error": "no path given"}, 400)
                return
            try:
                cwes = _parse_cwe_param(body.get("cwes"))
            except ValueError as e:
                self._json({"error": str(e)}, 400)
                return
            reachable_only = bool(body.get("reachable_only", False))
            verify_dynamic = bool(body.get("verify_dynamic", False))
            self._json(_scan_payload(
                spath, roots, cwes=cwes, reachable_only=reachable_only,
                verify_dynamic=verify_dynamic,
            ))
            return
        if path == "/api/verify-fix":
            before = (body.get("before") or "").strip()
            after = (body.get("after") or "").strip()
            if not before or not after:
                self._json({"error": "both before and after paths are required"}, 400)
                return
            try:
                cwes = _parse_cwe_param(body.get("cwes"))
            except ValueError as e:
                self._json({"error": str(e)}, 400)
                return
            reachable_only = bool(body.get("reachable_only", False))
            self._json(_verify_payload(before, after, roots, cwes=cwes, reachable_only=reachable_only))
            return
        self._json({"error": "not found"}, 404)

    def log_message(self, *args) -> None:  # keep the console quiet
        return


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> int:
    # Loopback-only by default: the endpoints read arbitrary local paths, so the
    # server must not be reachable off-box. The one sanctioned exception is a
    # container: there the container's own network namespace plus a loopback host
    # port-mapping (`-p 127.0.0.1:8765:8765`) provide that isolation instead, and
    # the process must bind 0.0.0.0 to be reachable through the mapping at all.
    # ARGVGUARD_ALLOW_NONLOOPBACK=1 (set by the Docker image) permits that bind,
    # and because that bind is not a trusted boundary on its own, it also triggers
    # the one-time access token below. The Host-header guard stays on as additional
    # defense-in-depth against DNS-rebinding from a browser page.
    allow_nonloopback = os.environ.get("ARGVGUARD_ALLOW_NONLOOPBACK") == "1"
    if not _is_loopback(host) and not allow_nonloopback:
        print(f"argv-guard: refusing to bind {host}. This UI reads arbitrary local "
              f"paths, so it stays loopback-only; use 127.0.0.1. (In a container, "
              f"set ARGVGUARD_ALLOW_NONLOOPBACK=1 and publish on 127.0.0.1.)",
              file=sys.stderr)
        return 2
    httpd = ThreadingHTTPServer((host, port), _Handler)

    # A non-loopback bind is not a trusted boundary on its own (the Host header is
    # client-controlled, and a user may publish the port wider than documented), so
    # it requires a per-start access token: every /api request and the page itself
    # must carry it. A loopback bind is already off-box-safe, so it stays tokenless
    # and frictionless. The token is never embedded in the served page.
    token = None if _is_loopback(host) else secrets.token_urlsafe(32)
    httpd.access_token = token
    # Optional path confinement (the Docker image sets ARGVGUARD_SCAN_ROOT): when
    # set, scan/verify-fix refuse any path outside these roots.
    httpd.scan_roots = _scan_roots_from_env()

    # Even bound to 0.0.0.0, the Host guard answers that literal with 403, so
    # advertise the address a browser should actually use.
    display_host = host if _is_loopback(host) else "127.0.0.1"
    query = f"?token={token}" if token else ""
    url = f"http://{display_host}:{port}/{query}"
    print(f"argv-guard UI serving at http://{display_host}:{port}/")
    print("  endpoints: GET /api/kb · POST /api/scan · POST /api/verify-fix")
    if token:
        # The container cannot know the host-side published port, so print the
        # token on its own line and show the in-container URL with it attached.
        print(f"  access token (required): {token}")
        print(f"  open (use your published host port): {url}")
    if httpd.scan_roots:
        print(f"  scan paths confined to: {', '.join(str(r) for r in httpd.scan_roots)}")
    print("  press Ctrl-C to stop")
    if open_browser and _is_loopback(host):
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nargv-guard UI stopped")
    finally:
        httpd.server_close()
    return 0
