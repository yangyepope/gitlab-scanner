# OSS Tool Distribution: install-tools.sh + Two-Stage Docker

## Status

Accepted (2026-06-15)

## Context

The scan pipeline depends on five binary OSS tools that don't ship via
pip (Trivy / Trufflehog / CodeQL / SpotBugs / Find-Sec-Bugs). Each has
its own release cadence, archive layout, and platform matrix; bundling
them inside the Python wheel is impractical (~2 GB combined, OS-specific
binaries).

We needed a single install mechanism that works in both:

1. **Local dev** — a contributor clones the repo, runs the scanner from
   their own machine. They shouldn't need to know each tool's download
   URL, hand-resolve versions, or pick platform-specific tarballs.
2. **Container build** — `docker build` produces the production image.
   The same install logic should run there with no fork.

The naive "just `apt install`" path doesn't fly: Trivy / CodeQL / etc.
aren't in distro repos. The Maven Central path only works for the Java
ecosystem. GitHub releases are the single intersection — and they each
ship with their own asset naming conventions, requiring per-tool URL
shape logic.

## Decision

### 1. Single bash entry point: `bin/install-tools.sh`

One script downloads all five tools to a configurable directory
(`SCANNER_TOOLS_DIR`, default `/opt/scanner-tools`). Each tool has its
own `install_<name>()` function with platform detection, URL composition,
sha-friendly version pinning, and idempotency checks. The script:

- Skips tools that already exist at the expected install path (FORCE=1
  to override).
- Uses `curl --http1.1 --retry-all-errors --retry 5` because GitHub CDN
  occasionally drops HTTP/2 streams mid-flight (curl exit 18); plain
  `--retry` doesn't recover from in-stream failures.
- Source URLs were verified against upstream release pages on the date
  in the script header; the version pin comment doubles as a bump-by
  date hint.

Find-Sec-Bugs is special-cased to Maven Central (`repo1.maven.org`)
because the project's GitHub releases page contains tags only — no JAR
assets.

### 2. Two stages in the Dockerfile

Stage 1 (`debian:bookworm-slim`) is a "toolchain" stage that contains
`apt install ca-certificates curl tar` and a `RUN bash install-tools.sh`.
Stage 2 (`python:3.13-slim`) is the runtime; it `COPY --from=toolchain`
pulls in `/opt/scanner-tools` and adds the JDK + Maven + git via apt.

This split is deliberate:

- The toolchain stage's 1.7 GB of downloads (CodeQL bundle dominates)
  doesn't bloat the runtime image's apt-cache layer.
- A change to the runtime layer (e.g. bumping a pip dep) doesn't
  invalidate the cached toolchain download. Conversely, bumping a tool
  version doesn't trigger a JDK reinstall.
- The runtime stage stays close to its base image's hardening / security
  surface (we don't drag in build-time apt packages).

### 3. Build context = repo root

`docker-compose.yml` sets `build: { context: ., dockerfile: backend/Dockerfile }`
so the Dockerfile can `COPY bin/install-tools.sh` (which sits at repo
root, not under `backend/`). Backend code paths consequently need the
`backend/` prefix (`COPY backend/app ./app`, etc.).

### 4. The same env vars work everywhere

Both the local `bin/env.sh` and the Dockerfile's `ENV` block set the
same five `*_BINARY` / `*_JAR` variables. Settings.py reads them via
pydantic-settings, so the engine code path is identical regardless of
where the scanner is running.

## Consequences

### Pros

- One source of truth for "how do I install the scanner's tools" —
  contributors and CI use the same script.
- Layer caching: tool downloads cost ~5 min once; subsequent `docker build`
  invocations skip them unless `install-tools.sh` itself changes.
- Each engine remains `*_OPTIONAL=true` (default), so a fresh clone
  without `install-tools.sh` having been run still produces a working
  scanner (Semgrep + AI + extractors).

### Cons

- The script is bash, which means Windows contributors need WSL or
  Docker Desktop. Acceptable since the scanner runs in Linux anyway.
- Tool version pins live in `install-tools.sh` rather than a structured
  lockfile. Tradeoff: simpler script vs less rigid version control.
  When that becomes painful, a YAML manifest + python-driven downloader
  could replace the bash.
- The CodeQL bundle is ~773 MB compressed / ~1.7 GB extracted — the
  toolchain stage materially increases image build time. Mitigated by
  Docker layer cache; first-time builds are slow but rebuilds are fast.

### Not done

- Checksum verification per tool. The download URLs are over HTTPS; for
  air-gapped or compliance contexts we'd want sha256 pinning.
- arm64 CodeQL is mapped to linux64 via x86_64 emulation. CodeQL
  doesn't ship a native arm64 bundle yet; revisit when they do.

## Related

- `bin/install-tools.sh` — the installer
- `bin/env.sh` — env var exports for local dev
- `backend/Dockerfile` — two-stage definition
- `docker-compose.yml` — build context wiring
