"""Web UI endpoint tests.

Boots the real stdlib server on an ephemeral port and drives it over HTTP, so a
regression in the UI's scan/verify-fix wiring fails here (not only in the CLI).
Zero third-party deps: urllib + the server's own ThreadingHTTPServer.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from argvguard.web.server import _Handler

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"


def _server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


def _get(base, path):
    with urllib.request.urlopen(base + path, timeout=10) as r:
        return r.status, r.headers.get("Content-Type", ""), r.read()


def _post(base, path, obj):
    req = urllib.request.Request(
        base + path, data=json.dumps(obj).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, json.loads(r.read())


def test_web_endpoints():
    httpd, base = _server()
    try:
        # index page
        status, ctype, body = _get(base, "/")
        assert status == 200, status
        assert "text/html" in ctype, ctype
        assert b"argv-guard" in body

        # kb: all 30+ CLI binaries, with real stats
        status, ctype, body = _get(base, "/api/kb")
        assert status == 200
        kb = json.loads(body)
        assert len(kb["binaries"]) >= 30, len(kb["binaries"])
        assert kb["stats"]["options"] > 0 and kb["stats"]["subcommands"] > 0
        assert set(kb["effect_order"]) >= {"code_exec", "file_write", "ssrf"}

        # scan: matches the CLI's 19 findings on the git fixture, complete, and
        # the exec_site is relativized (no absolute home path leaked).
        status, rep = _post(base, "/api/scan",
                            {"path": str(FIX / "vuln_git_server.py")})
        assert status == 200
        assert rep["finding_count"] == 19, rep["finding_count"]
        assert rep["complete"] is True and rep["failed"] == 0
        assert rep["findings"], "expected findings"
        assert not rep["findings"][0]["exec_site"].startswith("/"), \
            rep["findings"][0]["exec_site"]

        # scan: missing path is an error, never a clean/empty success
        status, err = _post(base, "/api/scan", {"path": str(FIX / "nope_nope.py")})
        assert status == 200 and "error" in err

        # verify-fix: the bundled pair -> 1 fixed, 1 remaining, 1 vanished
        status, vf = _post(base, "/api/verify-fix", {
            "before": str(FIX / "verifyfix" / "before"),
            "after": str(FIX / "verifyfix" / "after"),
        })
        assert status == 200
        assert len(vf["fixed"]) == 1, vf["fixed"]
        assert len(vf["remaining"]) == 1, vf["remaining"]
        assert len(vf["vanished"]) == 1, vf["vanished"]
        assert vf["fixed"][0]["reason"], "fixed finding should name its mitigation"

        # env: reports cwd and which examples exist
        status, ctype, body = _get(base, "/api/env")
        assert status == 200
        env = json.loads(body)
        assert env["cwd"] and isinstance(env["examples"], list)

        # a non-JSON POST is refused (blunts cross-site form POSTs)
        req = urllib.request.Request(base + "/api/scan", data=b"path=x",
                                     headers={"Content-Type": "text/plain"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=10)
            raise AssertionError("expected 415 for non-JSON POST")
        except urllib.error.HTTPError as e:
            assert e.code == 415, e.code

        # a non-loopback Host header is refused (blunts DNS rebinding). The
        # second case is the trap: a hostname that merely starts with '127.' but
        # resolves off-box must not pass an IP-literal loopback check.
        for bad in ("evil.example.com", "127.evil.com"):
            req = urllib.request.Request(base + "/api/kb", headers={"Host": bad})
            try:
                urllib.request.urlopen(req, timeout=10)
                raise AssertionError(f"expected 403 for non-loopback Host {bad!r}")
            except urllib.error.HTTPError as e:
                assert e.code == 403, (bad, e.code)
    finally:
        httpd.shutdown()
        httpd.server_close()


def _server_with(**attrs):
    """A server with extra attributes (access_token, scan_roots) set, as serve()
    does for a non-loopback bind."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    for k, v in attrs.items():
        setattr(httpd, k, v)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


def test_access_token_gates_page_and_api():
    """When the server carries an access_token (set for a non-loopback bind), the
    page and every /api call must present it; a browser scraping GET / cannot learn
    it (it is never embedded in the response)."""
    httpd, base = _server_with(access_token="s3cret-TOKEN")
    try:
        # page without a token -> 401 (and the token is not leaked in the body)
        try:
            _get(base, "/")
            raise AssertionError("expected 401 for tokenless page")
        except urllib.error.HTTPError as e:
            assert e.code == 401, e.code
            assert b"s3cret-TOKEN" not in e.read()

        # page with ?token= -> 200
        status, ctype, body = _get(base, "/?token=s3cret-TOKEN")
        assert status == 200 and b"argv-guard" in body

        # api without a token -> 401
        try:
            _get(base, "/api/kb")
            raise AssertionError("expected 401 for tokenless api")
        except urllib.error.HTTPError as e:
            assert e.code == 401, e.code

        # api with the right header -> 200
        req = urllib.request.Request(base + "/api/kb",
                                     headers={"X-Argvguard-Token": "s3cret-TOKEN"})
        with urllib.request.urlopen(req, timeout=10) as r:
            assert r.status == 200

        # api with a wrong token -> 401
        req = urllib.request.Request(base + "/api/kb",
                                     headers={"X-Argvguard-Token": "wrong"})
        try:
            urllib.request.urlopen(req, timeout=10)
            raise AssertionError("expected 401 for wrong token")
        except urllib.error.HTTPError as e:
            assert e.code == 401, e.code

        # a non-ASCII token must 401, not crash the handler (compare_digest on str
        # raises TypeError for non-ASCII; the server compares bytes)
        try:
            _get(base, "/api/kb?token=%C3%A9")  # 'é' utf-8
            raise AssertionError("expected 401 for non-ASCII token")
        except urllib.error.HTTPError as e:
            assert e.code == 401, e.code
        # ...and the server is still healthy afterwards
        req = urllib.request.Request(base + "/api/kb",
                                     headers={"X-Argvguard-Token": "s3cret-TOKEN"})
        with urllib.request.urlopen(req, timeout=10) as r:
            assert r.status == 200
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_scan_root_confinement():
    """With scan_roots set, scan/verify-fix refuse any path outside the roots,
    including a traversal that resolves outside."""
    httpd, base = _server_with(scan_roots=[FIX.resolve()])
    try:
        # inside the root: works
        status, rep = _post(base, "/api/scan", {"path": str(FIX / "vuln_git_server.py")})
        assert status == 200 and rep.get("finding_count", 0) > 0, rep

        # outside the root: refused (never "clean")
        status, rep = _post(base, "/api/scan", {"path": "/etc/hosts"})
        assert status == 200 and "outside" in rep.get("error", ""), rep

        # traversal that resolves outside the root: refused
        status, rep = _post(base, "/api/scan", {"path": str(FIX / ".." / ".." / "etc")})
        assert "outside" in rep.get("error", ""), rep

        # verify-fix is confined on both paths
        status, rep = _post(base, "/api/verify-fix",
                            {"before": "/etc", "after": str(FIX / "verifyfix" / "after")})
        assert "outside" in rep.get("error", ""), rep
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_bad_content_length_is_rejected_promptly():
    """A non-numeric/negative length is a 400 and an oversized one a 413, both sent
    without reading (or blocking on) the body."""
    import socket

    httpd, base = _server()
    _, port = httpd.server_address
    try:
        def status_line(cl: str) -> str:
            s = socket.create_connection(("127.0.0.1", port), timeout=10)
            s.sendall((f"POST /api/scan HTTP/1.1\r\nHost: localhost\r\n"
                       f"Content-Type: application/json\r\n"
                       f"Content-Length: {cl}\r\n\r\n").encode())
            s.settimeout(10)
            first = s.recv(256).decode("latin1").split("\r\n", 1)[0]
            s.close()
            return first

        assert "413" in status_line("999999999"), "oversized length should be 413"
        assert "400" in status_line("-5"), "negative length should be 400"
        assert "400" in status_line("abc"), "non-numeric length should be 400"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_nonloopback_bind_is_opt_in():
    """serve() stays loopback-only by default and binds a non-loopback host only
    when ARGVGUARD_ALLOW_NONLOOPBACK=1 (the container escape hatch).

    No pytest fixtures: tests/run.py calls each test with no arguments, so env and
    the server class are swapped by hand and restored in finally. A fake server
    whose serve_forever() returns at once keeps the test from blocking."""
    import os
    from argvguard.web import server

    instances = []

    class _FakeServer:
        def __init__(self, addr, handler):
            self.addr = addr
            instances.append(self)

        def serve_forever(self):
            raise KeyboardInterrupt  # serve() treats this as a clean stop -> 0

        def server_close(self):
            pass

    real_server = server.ThreadingHTTPServer
    saved_env = os.environ.get("ARGVGUARD_ALLOW_NONLOOPBACK")

    def _set_env(val):
        if val is None:
            os.environ.pop("ARGVGUARD_ALLOW_NONLOOPBACK", None)
        else:
            os.environ["ARGVGUARD_ALLOW_NONLOOPBACK"] = val

    server.ThreadingHTTPServer = _FakeServer
    try:
        # default: refuse a non-loopback bind, before any socket is opened
        _set_env(None)
        assert server.serve(host="0.0.0.0", port=0, open_browser=False) == 2

        # opt-in: the guard is lifted, serve() binds AND mints an access token
        _set_env("1")
        assert server.serve(host="0.0.0.0", port=0, open_browser=False) == 0
        assert instances[-1].access_token, "non-loopback bind must mint a token"

        # a loopback host never needs the opt-in, and stays tokenless
        _set_env(None)
        assert server.serve(host="127.0.0.1", port=0, open_browser=False) == 0
        assert instances[-1].access_token is None, "loopback bind stays tokenless"
    finally:
        server.ThreadingHTTPServer = real_server
        _set_env(saved_env)


if __name__ == "__main__":
    test_web_endpoints()
    test_access_token_gates_page_and_api()
    test_scan_root_confinement()
    test_bad_content_length_is_rejected_promptly()
    test_nonloopback_bind_is_opt_in()
    print("ok")
