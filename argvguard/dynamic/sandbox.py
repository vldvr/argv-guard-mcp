"""Isolated sandbox runner for safe canary PoC execution.

Supports two execution modes:
- local: ephemeral TemporaryDirectory, scrubbed environment (no user tokens/secrets),
  strict timeout, stdin=DEVNULL, no shell unless explicitly invoked by the CWE-78 probe.
- docker: optional container wrapper (`docker run --rm --network=none --read-only
  --tmpfs /tmp:rw,size=32m`) when `--sandbox docker` is requested.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

_SAFE_PATH = "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin"


@dataclass
class RunResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    error: Optional[str] = None


def scrubbed_env(home_dir: Path, extra: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Build a minimal environment stripped of host credentials and tokens."""
    env = {
        "PATH": os.environ.get("PATH") or _SAFE_PATH,
        "HOME": str(home_dir),
        "TMPDIR": str(home_dir),
        "LC_ALL": "C",
        "LANG": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    if extra:
        env.update(extra)
    return env


def docker_available(timeout: float = 2.0) -> bool:
    """Return True if the docker CLI is present and the daemon responds."""
    if not shutil.which("docker"):
        return False
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def write_canary_script(path: Path, marker_file: Path, canary: str) -> Path:
    """Create a tiny harmless executable script that writes `canary` to `marker_file`."""
    script = (
        "#!/bin/sh\n"
        f"printf '%s' '{canary}' > '{marker_file}'\n"
        "exit 0\n"
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class Sandbox:
    """Context manager providing an isolated temporary directory and bounded exec."""

    def __init__(
        self,
        mode: str = "local",
        timeout: float = 5.0,
        docker_image: str = "python:3.12-slim",
    ) -> None:
        if mode not in ("local", "docker"):
            raise ValueError(f"unsupported sandbox mode: {mode!r}")
        self.mode = mode
        self.timeout = max(0.5, float(timeout))
        self.docker_image = docker_image
        self._tmp: Optional[tempfile.TemporaryDirectory] = None
        self.workdir: Path = Path(".")

    def __enter__(self) -> "Sandbox":
        self._tmp = tempfile.TemporaryDirectory(prefix="argvguard_poc_")
        self.workdir = Path(self._tmp.name).resolve()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None

    def run(
        self,
        argv: list[str],
        *,
        cwd: Optional[Path] = None,
        extra_env: Optional[dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> RunResult:
        """Run `argv` (never shell=True) inside the sandbox with bounded timeout."""
        eff_timeout = self.timeout if timeout is None else max(0.5, float(timeout))
        eff_cwd = cwd or self.workdir

        if self.mode == "docker":
            rel_cwd = "."
            try:
                rel_cwd = str(eff_cwd.resolve().relative_to(self.workdir))
            except ValueError:
                rel_cwd = "."
            container_wd = "/work" if rel_cwd == "." else f"/work/{rel_cwd}"
            # Translate paths inside workdir to /work inside the container.
            wd_str = str(self.workdir)
            mapped_argv = [a.replace(wd_str, "/work") for a in argv]
            cmd = [
                "docker", "run", "--rm",
                "--network=none",
                "--read-only",
                "--tmpfs", "/tmp:rw,size=32m",
                "-v", f"{wd_str}:/work:rw",
                "-w", container_wd,
            ]
            if extra_env:
                for k, v in extra_env.items():
                    cmd.extend(["-e", f"{k}={v.replace(wd_str, '/work')}"])
            cmd.append(self.docker_image)
            cmd.extend(mapped_argv)
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    errors="replace",
                    timeout=eff_timeout,
                    check=False,
                )
                return RunResult(proc.returncode, proc.stdout, proc.stderr)
            except subprocess.TimeoutExpired as e:
                return RunResult(
                    -1,
                    (e.stdout or "") if isinstance(e.stdout, str) else "",
                    (e.stderr or "") if isinstance(e.stderr, str) else "",
                    timed_out=True,
                    error="timeout",
                )
            except OSError as e:
                return RunResult(-1, "", "", error=str(e))

        # Local isolated tmpdir execution
        env = scrubbed_env(self.workdir, extra_env)
        try:
            proc = subprocess.run(
                argv,
                cwd=str(eff_cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                timeout=eff_timeout,
                check=False,
            )
            return RunResult(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired as e:
            return RunResult(
                -1,
                (e.stdout or "") if isinstance(e.stdout, str) else "",
                (e.stderr or "") if isinstance(e.stderr, str) else "",
                timed_out=True,
                error="timeout",
            )
        except OSError as e:
            return RunResult(-1, "", "", error=str(e))
