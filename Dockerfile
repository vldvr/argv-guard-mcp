# argv-guard: static argument-injection (CWE-88) scanner + local web UI.
#
# Ships the stdlib-only Python engine together with the Node/@babel extractor that
# powers TS/JS scanning, pinned to the versions CI runs (Python 3.12, Node 20).
# Runs from the source tree so the UI's example-path chips keep resolving.
# Stage 1: compile the zero-dependency Go AST extractor binary.
FROM golang:1.23-bookworm AS go-builder
WORKDIR /build/goext
COPY goext/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /argv-guard-go .

# Stage 2: runtime image (Python + Node extractor + prebuilt Go extractor binary).
FROM python:3.12-slim-bookworm

# Install the Node runtime for the TypeScript extractor.
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && apt-get purge -y curl \
 && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    # Sanctioned non-loopback bind: inside the container the network namespace
    # plus a loopback host port-mapping are the isolation boundary. This also makes
    # the server mint a one-time access token at startup (see argvguard/web/server.py).
    ARGVGUARD_ALLOW_NONLOOPBACK=1 \
    # Confine scans to the mounted tree (/scan) and the tool's own source (/app, so
    # the UI's example chips work); a reachable endpoint cannot read the rest of fs.
    ARGVGUARD_SCAN_ROOT=/scan:/app

WORKDIR /app

# Install the Node extractor's deps first, in their own layer (they change rarely
# and this keeps rebuilds fast). node_modules is .dockerignore'd, so the later
# source COPY does not clobber what `npm ci` builds here.
COPY tsjs/package.json tsjs/package-lock.json ./tsjs/
RUN cd tsjs && npm ci

# Then the rest of the source tree + prebuilt Go extractor binary.
COPY . .
COPY --from=go-builder /argv-guard-go ./goext/argv-guard-go

# Drop privileges. The app only reads at runtime (compose mounts the image
# read-only), so an unprivileged user is enough.
RUN useradd --create-home --uid 10001 appuser \
 && chown -R appuser:appuser /app
USER appuser

EXPOSE 8765

# Python as PID 1 ignores SIGTERM; SIGINT is the server's clean-shutdown path, so
# `docker stop` stops the UI at once instead of waiting out the 10s timeout.
STOPSIGNAL SIGINT

ENTRYPOINT ["python3", "-m", "argvguard.cli"]
# Default: serve the web UI. Bind 0.0.0.0 so the loopback host port-mapping can
# reach it; publish on 127.0.0.1 (compose does) to keep it off-box.
CMD ["ui", "--host", "0.0.0.0", "--no-browser"]
