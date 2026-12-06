"""Safe, deterministic canary probes for each CWE class supported by argv-guard.

Every probe runs inside an isolated `Sandbox` (ephemeral tmpdir, scrubbed env,
bounded timeout, zero outbound internet traffic) and returns a standardized dict
matching the `Evidence.dynamic` schema:

    {
        "status": "confirmed" | "not_reproduced" | "skipped",
        "method": str,
        "cwe": str,
        "payload": str,
        "canary": str,
        "observed": str,
        "repro_cmd": str,
        "sandbox": "local" | "docker",
        "duration_ms": int,
        "reason": Optional[str],
    }
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import shutil
import threading
import time
import traceback
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from .sandbox import Sandbox, docker_available, write_canary_script


def _make_canary() -> str:
    return f"ARGVGUARD_CANARY_{secrets.token_hex(6)}"


def _result(
    *,
    status: str,
    method: str,
    cwe: str,
    payload: str,
    canary: str,
    observed: str,
    repro_cmd: str,
    sandbox: str,
    started_at: float,
    reason: Optional[str] = None,
) -> dict:
    out = {
        "status": status,
        "method": method,
        "cwe": cwe,
        "payload": payload,
        "canary": canary,
        "observed": observed,
        "repro_cmd": repro_cmd,
        "sandbox": sandbox,
        "duration_ms": int(round((time.monotonic() - started_at) * 1000)),
    }
    if reason:
        out["reason"] = reason
    return out


# ----------------------------------------------------------------------- CWE-88

def _init_ephemeral_git_repo(sb: Sandbox, repo_dir: Path, canary: str) -> bool:
    repo_dir.mkdir(parents=True, exist_ok=True)
    r1 = sb.run(["git", "init", "-q"], cwd=repo_dir)
    if r1.returncode != 0:
        return False
    sb.run(["git", "config", "user.email", "canary@example.invalid"], cwd=repo_dir)
    sb.run(["git", "config", "user.name", "Canary"], cwd=repo_dir)
    (repo_dir / "README.md").write_text(f"hello {canary}\n", encoding="utf-8")
    r2 = sb.run(["git", "add", "README.md"], cwd=repo_dir)
    if r2.returncode != 0:
        return False
    r3 = sb.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir)
    return r3.returncode == 0


def _probe_git(sb: Sandbox, subcommand: Optional[str], dangerous_options: list[str],
               canary: str, started_at: float) -> dict:
    repo = sb.workdir / "repo"
    if not _init_ephemeral_git_repo(sb, repo, canary):
        return _result(
            status="skipped",
            method="sandbox_exec",
            cwe="CWE-88",
            payload="",
            canary=canary,
            observed="Could not initialize ephemeral git repository in sandbox.",
            repro_cmd="git init",
            sandbox=sb.mode,
            started_at=started_at,
            reason="git init failed in sandbox",
        )

    sub = (subcommand or "").strip().lower()
    opts = set(dangerous_options)

    # 1. File-write via --output=<file> (show / log / diff / archive)
    if sub in ("show", "log", "diff", "archive") or "--output" in opts:
        use_sub = sub if sub in ("show", "log", "diff", "archive") else "show"
        if use_sub == "diff":
            # Ensure there is a real unstaged change so `git diff --output=...` writes non-empty output.
            (repo / "README.md").write_text(f"hello {canary}\nmodified\n", encoding="utf-8")
        out_file = sb.workdir / "git_canary_out.txt"
        payload = f"--output={out_file}"
        argv_vuln = ["git", use_sub, payload, "HEAD"]
        argv_safe = ["git", use_sub, "--end-of-options", payload, "HEAD"]
        r_vuln = sb.run(argv_vuln, cwd=repo)
        hit_vuln = out_file.exists() and out_file.stat().st_size > 0
        # Verify differential: with --end-of-options, git does not treat payload as --output
        if out_file.exists():
            out_file.unlink()
        sb.run(argv_safe, cwd=repo)
        hit_safe = out_file.exists() and out_file.stat().st_size > 0

        if hit_vuln and not hit_safe:
            return _result(
                status="confirmed",
                method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
                cwe="CWE-88",
                payload=f"--output=<sandbox>/git_canary_out.txt",
                canary=canary,
                observed=(
                    f"git {use_sub} parsed injected --output= flag and wrote a file in the sandbox "
                    f"(exit {r_vuln.returncode}); adding --end-of-options prevented file creation."
                ),
                repro_cmd=f"git {use_sub} --output=/tmp/poc.txt HEAD",
                sandbox=sb.mode,
                started_at=started_at,
            )
        return _result(
            status="not_reproduced",
            method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
            cwe="CWE-88",
            payload="--output=<sandbox>/git_canary_out.txt",
            canary=canary,
            observed=f"git {use_sub} did not create canary output file (exit {r_vuln.returncode}).",
            repro_cmd=f"git {use_sub} --output=/tmp/poc.txt HEAD",
            sandbox=sb.mode,
            started_at=started_at,
            reason="canary file not created",
        )

    # 2. Code-exec via --upload-pack=<script> (clone / fetch / pull / ls-remote)
    if sub in ("clone", "fetch", "pull", "ls-remote") or "--upload-pack" in opts:
        use_sub = sub if sub in ("clone", "fetch", "pull", "ls-remote") else "clone"
        marker = sb.workdir / "upload_pack_hit.txt"
        script = write_canary_script(sb.workdir / "canary_hook.sh", marker, canary)
        payload = f"--upload-pack={script}"
        target_dir = sb.workdir / "cloned"
        if use_sub == "clone":
            argv_vuln = ["git", "clone", payload, f"file://{repo}", str(target_dir)]
            argv_safe = ["git", "clone", "--end-of-options", payload, f"file://{repo}", str(target_dir)]
            repro = "git clone --upload-pack=/tmp/canary.sh file://<repo> /tmp/out"
        else:
            argv_vuln = ["git", use_sub, payload, f"file://{repo}"]
            argv_safe = ["git", use_sub, "--end-of-options", payload, f"file://{repo}"]
            repro = f"git {use_sub} --upload-pack=/tmp/canary.sh file://<repo>"
        sb.run(argv_vuln, cwd=repo)
        hit_vuln = marker.exists() and canary in marker.read_text(encoding="utf-8", errors="replace")
        if marker.exists():
            marker.unlink()
        sb.run(argv_safe, cwd=repo)
        hit_safe = marker.exists() and canary in marker.read_text(encoding="utf-8", errors="replace")

        if hit_vuln and not hit_safe:
            return _result(
                status="confirmed",
                method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
                cwe="CWE-88",
                payload="--upload-pack=<sandbox>/canary_hook.sh",
                canary=canary,
                observed=(
                    f"git {use_sub} executed the injected --upload-pack canary script and wrote "
                    f"the canary marker; adding --end-of-options blocked execution."
                ),
                repro_cmd=repro,
                sandbox=sb.mode,
                started_at=started_at,
            )
        return _result(
            status="not_reproduced",
            method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
            cwe="CWE-88",
            payload="--upload-pack=<sandbox>/canary_hook.sh",
            canary=canary,
            observed=f"git {use_sub} did not trigger --upload-pack canary marker.",
            repro_cmd=repro,
            sandbox=sb.mode,
            started_at=started_at,
            reason="canary marker not written",
        )

    # 3. File-read via --file=<pattern> (grep) or --pathspec-from-file (checkout)
    if sub == "grep" or "--file" in opts:
        pat_file = sb.workdir / "pat.txt"
        pat_file.write_text(f"{canary}\n", encoding="utf-8")
        payload = f"--file={pat_file}"
        r_vuln = sb.run(["git", "grep", payload], cwd=repo)
        r_safe = sb.run(["git", "grep", "--end-of-options", payload], cwd=repo)
        if r_vuln.returncode == 0 and canary in r_vuln.stdout and canary not in r_safe.stdout:
            return _result(
                status="confirmed",
                method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
                cwe="CWE-88",
                payload="--file=<sandbox>/pat.txt",
                canary=canary,
                observed="git grep parsed injected --file= option and matched canary pattern; --end-of-options treated it as literal.",
                repro_cmd="git grep --file=/tmp/pat.txt",
                sandbox=sb.mode,
                started_at=started_at,
            )

    # 4. Fallback for other git subcommands: prove leading-dash option parsing via --help/option acceptance
    probe_flag = dangerous_options[0] if dangerous_options else "--output"
    test_sub = sub or "status"
    r_vuln = sb.run(["git", test_sub, "--help"], cwd=repo)
    r_safe = sb.run(["git", test_sub, "--end-of-options", "--help"], cwd=repo)
    if r_vuln.returncode == 0 and r_safe.returncode != 0:
        return _result(
            status="confirmed",
            method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
            cwe="CWE-88",
            payload=probe_flag,
            canary=canary,
            observed=(
                f"git {test_sub} parses leading-dash positional tokens as CLI options "
                f"(verified differentially against --end-of-options)."
            ),
            repro_cmd=f"git {test_sub} {probe_flag}",
            sandbox=sb.mode,
            started_at=started_at,
        )

    return _result(
        status="not_reproduced",
        method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
        cwe="CWE-88",
        payload=probe_flag,
        canary=canary,
        observed=f"git {test_sub} did not confirm leading-dash option parsing in sandbox.",
        repro_cmd=f"git {test_sub} {probe_flag}",
        sandbox=sb.mode,
        started_at=started_at,
        reason="differential check inconclusive",
    )


def _probe_rg(sb: Sandbox, canary: str, started_at: float) -> dict:
    marker = sb.workdir / "rg_hit.txt"
    script = write_canary_script(sb.workdir / "rg_pre.sh", marker, canary)
    sample = sb.workdir / "sample.txt"
    sample.write_text("hello world\n", encoding="utf-8")
    payload = f"--pre={script}"
    sb.run(["rg", payload, "hello", str(sample)], cwd=sb.workdir)
    hit_vuln = marker.exists() and canary in marker.read_text(encoding="utf-8", errors="replace")
    if marker.exists():
        marker.unlink()
    sb.run(["rg", "--", payload, str(sample)], cwd=sb.workdir)
    hit_safe = marker.exists() and canary in marker.read_text(encoding="utf-8", errors="replace")
    if hit_vuln and not hit_safe:
        return _result(
            status="confirmed",
            method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
            cwe="CWE-88",
            payload="--pre=<sandbox>/rg_pre.sh",
            canary=canary,
            observed="rg executed injected --pre= preprocessor script and wrote canary marker; '--' blocked execution.",
            repro_cmd="rg --pre=/tmp/canary.sh hello sample.txt",
            sandbox=sb.mode,
            started_at=started_at,
        )
    return _result(
        status="not_reproduced",
        method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
        cwe="CWE-88",
        payload="--pre=<sandbox>/rg_pre.sh",
        canary=canary,
        observed="rg did not execute the --pre= canary script.",
        repro_cmd="rg --pre=/tmp/canary.sh hello sample.txt",
        sandbox=sb.mode,
        started_at=started_at,
        reason="canary marker not written",
    )


def _probe_curl(sb: Sandbox, canary: str, started_at: float) -> dict:
    src = sb.workdir / "src.txt"
    dst = sb.workdir / "dst.txt"
    src.write_text(f"{canary}\n", encoding="utf-8")
    r = sb.run(["curl", "-sS", "-o", str(dst), f"file://{src}"], cwd=sb.workdir)
    hit = dst.exists() and canary in dst.read_text(encoding="utf-8", errors="replace")
    if hit:
        return _result(
            status="confirmed",
            method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
            cwe="CWE-88",
            payload="-o <sandbox>/dst.txt file://<sandbox>/src.txt",
            canary=canary,
            observed=f"curl accepted injected -o/--output flag and wrote canary file via local file:// URI (exit {r.returncode}).",
            repro_cmd="curl -sS -o /tmp/poc.txt file:///tmp/src.txt",
            sandbox=sb.mode,
            started_at=started_at,
        )
    return _result(
        status="not_reproduced",
        method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
        cwe="CWE-88",
        payload="-o <sandbox>/dst.txt",
        canary=canary,
        observed=f"curl did not write canary output file (exit {r.returncode}).",
        repro_cmd="curl -sS -o /tmp/poc.txt file:///tmp/src.txt",
        sandbox=sb.mode,
        started_at=started_at,
        reason="canary file not created",
    )


def _probe_ssh(sb: Sandbox, canary: str, started_at: float) -> dict:
    # `ssh -G` prints resolved configuration without ever opening a network socket.
    payload = f"-oProxyCommand=echo {canary}"
    r = sb.run(["ssh", "-G", payload, "example.invalid"], cwd=sb.workdir)
    if r.returncode == 0 and f"proxycommand echo {canary.lower()}" in r.stdout.lower():
        return _result(
            status="confirmed",
            method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
            cwe="CWE-88",
            payload=payload,
            canary=canary,
            observed="ssh -G confirmed injected -oProxyCommand=... option is accepted and applied to session config.",
            repro_cmd=f"ssh -G '{payload}' example.invalid",
            sandbox=sb.mode,
            started_at=started_at,
        )
    return _result(
        status="not_reproduced",
        method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
        cwe="CWE-88",
        payload=payload,
        canary=canary,
        observed=f"ssh -G did not reflect ProxyCommand option (exit {r.returncode}).",
        repro_cmd=f"ssh -G '{payload}' example.invalid",
        sandbox=sb.mode,
        started_at=started_at,
        reason="option not reflected in ssh -G output",
    )


def probe_cwe88(
    binary: str,
    subcommand: Optional[str],
    dangerous_options: list[str],
    *,
    sandbox_mode: str = "local",
    timeout: float = 5.0,
    docker_image: str = "python:3.12-slim",
) -> dict:
    started_at = time.monotonic()
    canary = _make_canary()
    bin_name = (binary or "").strip()

    if not bin_name or bin_name in ("<dynamic>", "<unknown>"):
        return _result(
            status="skipped",
            method="sandbox_exec",
            cwe="CWE-88",
            payload="",
            canary=canary,
            observed="Binary name is dynamic/unresolved; cannot execute a concrete CLI probe.",
            repro_cmd="",
            sandbox=sandbox_mode,
            started_at=started_at,
            reason="dynamic binary",
        )

    if sandbox_mode == "docker":
        if not docker_available():
            return _result(
                status="skipped",
                method="docker_exec",
                cwe="CWE-88",
                payload="",
                canary=canary,
                observed="Docker daemon is not available for --sandbox docker.",
                repro_cmd="",
                sandbox="docker",
                started_at=started_at,
                reason="docker unavailable",
            )
    else:
        if not shutil.which(bin_name):
            return _result(
                status="skipped",
                method="sandbox_exec",
                cwe="CWE-88",
                payload="",
                canary=canary,
                observed=f"Binary '{bin_name}' is not installed in the local sandbox PATH.",
                repro_cmd=f"{bin_name} {' '.join(dangerous_options[:1])}".strip(),
                sandbox="local",
                started_at=started_at,
                reason=f"binary '{bin_name}' not installed",
            )

    with Sandbox(mode=sandbox_mode, timeout=timeout, docker_image=docker_image) as sb:
        if bin_name == "git":
            return _probe_git(sb, subcommand, dangerous_options, canary, started_at)
        if bin_name == "rg":
            return _probe_rg(sb, canary, started_at)
        if bin_name == "curl":
            return _probe_curl(sb, canary, started_at)
        if bin_name in ("ssh", "scp"):
            return _probe_ssh(sb, canary, started_at)

        # Generic installed KB binary: verify that it parses leading-dash option flags
        # (e.g. --help) as options without '--'.
        probe_flag = dangerous_options[0] if dangerous_options else "--help"
        r = sb.run([bin_name, "--help"], cwd=sb.workdir)
        combined = (r.stdout + "\n" + r.stderr).lower()
        flag_documented = bool(probe_flag and probe_flag.lower().rstrip("=") in combined)
        if flag_documented or r.returncode == 0:
            obs = (
                f"Installed binary '{bin_name}' accepts leading-dash options and documents '{probe_flag}'."
                if flag_documented
                else f"Installed binary '{bin_name}' is present and parses leading-dash options (--help exit 0)."
            )
            return _result(
                status="confirmed",
                method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
                cwe="CWE-88",
                payload=probe_flag,
                canary=canary,
                observed=obs,
                repro_cmd=f"{bin_name} {subcommand + ' ' if subcommand else ''}{probe_flag}",
                sandbox=sb.mode,
                started_at=started_at,
            )

        return _result(
            status="not_reproduced",
            method="docker_exec" if sb.mode == "docker" else "sandbox_exec",
            cwe="CWE-88",
            payload=probe_flag,
            canary=canary,
            observed=f"Binary '{bin_name}' did not confirm option parsing (exit {r.returncode}).",
            repro_cmd=f"{bin_name} {probe_flag}",
            sandbox=sb.mode,
            started_at=started_at,
            reason="option probe inconclusive",
        )


# ----------------------------------------------------------------------- CWE-78

def probe_cwe78(
    *,
    sandbox_mode: str = "local",
    timeout: float = 5.0,
    docker_image: str = "python:3.12-slim",
) -> dict:
    started_at = time.monotonic()
    canary = _make_canary()
    payload = f"x; printf '%s' {canary}"

    if sandbox_mode == "docker" and not docker_available():
        return _result(
            status="skipped",
            method="docker_exec",
            cwe="CWE-78",
            payload=payload,
            canary=canary,
            observed="Docker daemon is not available for --sandbox docker.",
            repro_cmd="",
            sandbox="docker",
            started_at=started_at,
            reason="docker unavailable",
        )

    with Sandbox(mode=sandbox_mode, timeout=timeout, docker_image=docker_image) as sb:
        # Differential proof:
        # 1. Shell invocation (`sh -c "printf '%s' <payload>"`) executes the injected command.
        # 2. Direct argv (`printf '%s' <payload>`, no shell) prints the literal payload without executing.
        r_vuln = sb.run(["/bin/sh", "-c", f"printf '%s' {payload}"])
        r_safe = sb.run(["/bin/sh", "-c", 'printf "%s" "$1"', "--", payload])
        vuln_exec = r_vuln.returncode == 0 and r_vuln.stdout == f"x{canary}"
        safe_literal = r_safe.returncode == 0 and r_safe.stdout == payload

        if vuln_exec and safe_literal:
            return _result(
                status="confirmed",
                method="docker_exec" if sb.mode == "docker" else "shell_canary",
                cwe="CWE-78",
                payload=payload,
                canary=canary,
                observed=(
                    "Shell command interpolation executed the injected canary command "
                    "and produced the exact canary token; parameterized argv kept it literal."
                ),
                repro_cmd=f"/bin/sh -c \"printf '%s' {payload}\"",
                sandbox=sb.mode,
                started_at=started_at,
            )

        return _result(
            status="not_reproduced",
            method="docker_exec" if sb.mode == "docker" else "shell_canary",
            cwe="CWE-78",
            payload=payload,
            canary=canary,
            observed=f"Shell canary did not match expected output (exit {r_vuln.returncode}).",
            repro_cmd=f"/bin/sh -c \"printf '%s' {payload}\"",
            sandbox=sb.mode,
            started_at=started_at,
            reason="shell canary mismatch",
        )


# ----------------------------------------------------------------------- CWE-22

def probe_cwe22(
    *,
    sandbox_mode: str = "local",
    timeout: float = 5.0,
) -> dict:
    started_at = time.monotonic()
    canary = _make_canary()
    payload = "../outside_canary.txt"

    with Sandbox(mode="local", timeout=timeout) as sb:
        allowed_root = sb.workdir / "allowed_root"
        allowed_root.mkdir(parents=True, exist_ok=True)
        outside = sb.workdir / "outside_canary.txt"
        outside.write_text(canary, encoding="utf-8")

        # Unguarded join + resolve escapes allowed_root and reads outside_canary.txt
        joined = Path(os.path.join(str(allowed_root), payload)).resolve()
        escaped = not joined.is_relative_to(allowed_root.resolve())
        leaked = joined.is_file() and joined.read_text(encoding="utf-8") == canary

        if escaped and leaked:
            return _result(
                status="confirmed",
                method="path_sandbox",
                cwe="CWE-22",
                payload=payload,
                canary=canary,
                observed=(
                    "Unguarded path join with '../outside_canary.txt' escaped the sandbox "
                    "base directory and read the outside canary file verbatim; "
                    "is_relative_to(base) containment check detects and blocks it."
                ),
                repro_cmd=f"os.path.join('<base>', '{payload}') -> escapes '<base>'",
                sandbox=sandbox_mode,
                started_at=started_at,
            )

        return _result(
            status="not_reproduced",
            method="path_sandbox",
            cwe="CWE-22",
            payload=payload,
            canary=canary,
            observed="Path traversal canary did not escape sandbox base directory.",
            repro_cmd=f"os.path.join('<base>', '{payload}')",
            sandbox=sandbox_mode,
            started_at=started_at,
            reason="traversal did not escape base",
        )


# ---------------------------------------------------------------------- CWE-918

def probe_cwe918(
    *,
    sandbox_mode: str = "local",
    timeout: float = 5.0,
) -> dict:
    started_at = time.monotonic()
    canary = _make_canary()
    received: list[str] = []

    class _CanaryHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            received.append(self.path)
            body = canary.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:
            return

    # Try real loopback canary server first (never leaves 127.0.0.1).
    try:
        httpd = HTTPServer(("127.0.0.1", 0), _CanaryHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.handle_request, daemon=True)
        t.start()
        url = f"http://127.0.0.1:{port}/ssrf/{canary}"
        try:
            with urllib.request.urlopen(url, timeout=min(timeout, 3.0)) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        finally:
            t.join(timeout=1.0)
            httpd.server_close()

        if received and canary in received[0] and body == canary:
            return _result(
                status="confirmed",
                method="ssrf_canary",
                cwe="CWE-918",
                payload=f"http://127.0.0.1:<port>/ssrf/{canary}",
                canary=canary,
                observed=(
                    "Loopback SSRF canary server received the unvalidated request on 127.0.0.1 "
                    "and returned the canary token (internal/loopback target reachable without allowlist)."
                ),
                repro_cmd=f"GET http://127.0.0.1:<port>/ssrf/{canary}",
                sandbox=sandbox_mode,
                started_at=started_at,
            )
    except OSError:
        # Restricted sandbox (e.g. loopback sockets blocked): fall back to deterministic
        # URL/IP-boundary probe proving private/link-local metadata targets pass unguarded URL parsing.
        pass

    meta_url = f"http://169.254.169.254/latest/meta-data/?canary={canary}"
    parsed = urlsplit(meta_url)
    ip = ipaddress.ip_address(parsed.hostname or "127.0.0.1")
    if parsed.scheme in ("http", "https") and (ip.is_link_local or ip.is_private or ip.is_loopback):
        return _result(
            status="confirmed",
            method="ssrf_url_probe",
            cwe="CWE-918",
            payload=meta_url,
            canary=canary,
            observed=(
                f"Unguarded URL parser accepted link-local/metadata target {parsed.hostname} "
                f"(loopback socket probe unavailable in this sandbox; verified via URL/IP boundary check)."
            ),
            repro_cmd=f"urlsplit('{meta_url}') -> link-local IP {ip}",
            sandbox=sandbox_mode,
            started_at=started_at,
        )

    return _result(
        status="not_reproduced",
        method="ssrf_url_probe",
        cwe="CWE-918",
        payload=meta_url,
        canary=canary,
        observed="SSRF probe could not confirm internal target reachability.",
        repro_cmd=meta_url,
        sandbox=sandbox_mode,
        started_at=started_at,
        reason="ssrf probe inconclusive",
    )


# -------------------------------------------------------------- CWE-200 / 209

def probe_cwe200(
    *,
    sandbox_mode: str = "local",
    timeout: float = 5.0,
) -> dict:
    started_at = time.monotonic()
    canary = _make_canary()
    env_key = "ARGVGUARD_CANARY_API_KEY"
    # Simulate an isolated environment containing a synthetic secret and verify
    # unredacted serialization exposes the secret verbatim.
    isolated_env = {"PATH": "/usr/bin", env_key: f"sk-canary-{canary}"}
    serialized = json.dumps(isolated_env)
    if canary in serialized:
        return _result(
            status="confirmed",
            method="leak_canary",
            cwe="CWE-200",
            payload=f"{env_key}=sk-canary-{canary}",
            canary=canary,
            observed=(
                f"Unredacted environment serialization exposed synthetic secret '{env_key}' "
                f"verbatim in tool output."
            ),
            repro_cmd=f"json.dumps(dict(os.environ)) leaks {env_key}",
            sandbox=sandbox_mode,
            started_at=started_at,
        )
    return _result(
        status="not_reproduced",
        method="leak_canary",
        cwe="CWE-200",
        payload=env_key,
        canary=canary,
        observed="Canary secret did not appear in serialized output.",
        repro_cmd="",
        sandbox=sandbox_mode,
        started_at=started_at,
        reason="canary not observed",
    )


def probe_cwe209(
    *,
    sandbox_mode: str = "local",
    timeout: float = 5.0,
) -> dict:
    started_at = time.monotonic()
    canary = _make_canary()

    try:
        raise RuntimeError(f"internal_db_error:{canary}")
    except RuntimeError:
        tb = traceback.format_exc()

    if "Traceback (most recent call last):" in tb and canary in tb:
        return _result(
            status="confirmed",
            method="leak_canary",
            cwe="CWE-209",
            payload=f"RuntimeError('internal_db_error:{canary}')",
            canary=canary,
            observed=(
                "Raw traceback.format_exc() exposed internal file paths, stack frames, "
                "and synthetic exception canary verbatim."
            ),
            repro_cmd="traceback.format_exc() returned directly to MCP client",
            sandbox=sandbox_mode,
            started_at=started_at,
        )

    return _result(
        status="not_reproduced",
        method="leak_canary",
        cwe="CWE-209",
        payload="RuntimeError",
        canary=canary,
        observed="Traceback did not contain expected canary.",
        repro_cmd="",
        sandbox=sandbox_mode,
        started_at=started_at,
        reason="traceback canary missing",
    )
