#!/usr/bin/env bash
#
# install-tools.sh — download the open-source security tools this
# scanner depends on at runtime.
#
# Used in two contexts:
#   1. Docker build (backend/Dockerfile RUNs this once)
#   2. Local development (`./bin/install-tools.sh && source bin/env.sh`)
#
# Tools installed:
#   - trivy           (CVE / IaC / secrets scanner)
#   - trufflehog      (deep secrets scanner)
#   - gitleaks        (secrets scanner — corroborates trufflehog)
#   - nuclei          (bounded DAST — active template-based scanner)
#   - retire          (retire.js — known-vulnerable JS deps; needs Node/npm)
#   - codeql          (call-graph + security suite — ~1.2 GB)
#   - spotbugs        (Java bytecode SAST)
#   - findsecbugs.jar (SpotBugs security plugin)
#
# Skipped:
#   - semgrep / bandit — installed via pip (see pyproject.toml)
#   - jdk / maven     — installed via apt in the Dockerfile
#                       (project's gradlew wrapper is shipped with each repo)
#
# Customize via environment variables before invoking:
#   SCANNER_TOOLS_DIR   target install dir (default: /opt/scanner-tools)
#   TRIVY_VERSION       e.g. 0.71.1
#   TRUFFLEHOG_VERSION  e.g. 3.95.5
#   CODEQL_VERSION      e.g. 2.25.6
#   SPOTBUGS_VERSION    e.g. 4.10.2
#   FINDSECBUGS_VERSION e.g. 1.14.0
#
# Idempotent: each tool is skipped if already present at the expected
# install path. Set FORCE=1 to re-download.
#
# Versions below were verified against upstream release pages on
# 2026-06-15. Bump them as upstream cuts new releases.
#
set -euo pipefail

# ── Configuration ───────────────────────────────────────────────────

SCANNER_TOOLS_DIR="${SCANNER_TOOLS_DIR:-/opt/scanner-tools}"
FORCE="${FORCE:-0}"

# Each `# renovate:` annotation below is read by Renovate's customManager
# (see /renovate.json) so the version pins auto-bump via PR. Keep the
# comment immediately above the `*_VERSION=` line — Renovate uses
# proximity to bind the two.

# renovate: datasource=github-releases depName=aquasecurity/trivy
TRIVY_VERSION="${TRIVY_VERSION:-0.71.1}"

# renovate: datasource=github-releases depName=trufflesecurity/trufflehog
TRUFFLEHOG_VERSION="${TRUFFLEHOG_VERSION:-3.95.5}"

# renovate: datasource=github-releases depName=github/codeql-action extractVersion=^codeql-bundle-v(?<version>.+)$
CODEQL_VERSION="${CODEQL_VERSION:-2.25.6}"

# renovate: datasource=github-releases depName=spotbugs/spotbugs
SPOTBUGS_VERSION="${SPOTBUGS_VERSION:-4.10.2}"

# Find-Sec-Bugs publishes JARs to Maven Central, not GitHub releases.
# renovate: datasource=maven depName=com.h3xstream.findsecbugs:findsecbugs-plugin registryUrl=https://repo1.maven.org/maven2
FINDSECBUGS_VERSION="${FINDSECBUGS_VERSION:-1.14.0}"

# renovate: datasource=github-releases depName=dependency-check/DependencyCheck
DEPENDENCY_CHECK_VERSION="${DEPENDENCY_CHECK_VERSION:-12.2.2}"

# renovate: datasource=github-releases depName=DeusData/codebase-memory-mcp
CODEBASE_MEMORY_VERSION="${CODEBASE_MEMORY_VERSION:-0.8.1}"

# renovate: datasource=github-releases depName=gitleaks/gitleaks
GITLEAKS_VERSION="${GITLEAKS_VERSION:-8.21.2}"

# renovate: datasource=github-releases depName=projectdiscovery/nuclei
NUCLEI_VERSION="${NUCLEI_VERSION:-3.3.7}"

# ── Platform detection ─────────────────────────────────────────────

UNAME_S=$(uname -s | tr '[:upper:]' '[:lower:]')
UNAME_M=$(uname -m)

case "${UNAME_S}" in
    linux)  OS=linux ;;
    darwin) OS=darwin ;;
    *) echo "ERROR: unsupported OS ${UNAME_S}"; exit 1 ;;
esac

case "${UNAME_M}" in
    x86_64|amd64) ARCH=amd64; CODEQL_ARCH=x64 ;;
    aarch64|arm64) ARCH=arm64; CODEQL_ARCH=arm64 ;;
    *) echo "ERROR: unsupported arch ${UNAME_M}"; exit 1 ;;
esac

echo ">> Installing scanner tools to ${SCANNER_TOOLS_DIR} (${OS}/${ARCH})"

mkdir -p "${SCANNER_TOOLS_DIR}/bin"
mkdir -p "${SCANNER_TOOLS_DIR}/lib"

# ── Helpers ─────────────────────────────────────────────────────────

skip_if_present() {
    local path="$1"
    if [ "${FORCE}" = "1" ]; then
        return 1
    fi
    if [ -e "${path}" ]; then
        echo "   already present: ${path}"
        return 0
    fi
    return 1
}

download() {
    local url="$1"
    local dest="$2"
    echo "   downloading: ${url}"
    # --http1.1: github CDN occasionally fails mid-stream on HTTP/2 with
    #   "stream X was not closed cleanly" (curl exit 18). HTTP/1.1 is
    #   slightly slower but immune.
    # --retry-all-errors: curl's plain --retry only retries on a narrow
    #   set of errors (connect timeouts, 5xx); --retry-all-errors covers
    #   exit-18 and partial transfers too. Available curl >= 7.71.
    curl -fSL --http1.1 \
        --retry 5 --retry-delay 3 --retry-all-errors --max-time 1800 \
        "${url}" -o "${dest}"
}

# ── Trivy ───────────────────────────────────────────────────────────

install_trivy() {
    local target="${SCANNER_TOOLS_DIR}/bin/trivy"
    if skip_if_present "${target}"; then return 0; fi

    # Trivy uses capitalized arch in its asset names (Linux-64bit / Linux-ARM64).
    local trivy_arch
    case "${ARCH}" in
        amd64) trivy_arch="64bit" ;;
        arm64) trivy_arch="ARM64" ;;
    esac
    local trivy_os
    case "${OS}" in linux) trivy_os="Linux" ;; darwin) trivy_os="macOS" ;; esac

    local url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${trivy_os}-${trivy_arch}.tar.gz"
    local tmp
    tmp=$(mktemp -d)
    download "${url}" "${tmp}/trivy.tar.gz"
    tar -xzf "${tmp}/trivy.tar.gz" -C "${tmp}" trivy
    install -m 755 "${tmp}/trivy" "${target}"
    rm -rf "${tmp}"
}

# ── Trufflehog ──────────────────────────────────────────────────────

install_trufflehog() {
    local target="${SCANNER_TOOLS_DIR}/bin/trufflehog"
    if skip_if_present "${target}"; then return 0; fi

    local url="https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_${OS}_${ARCH}.tar.gz"
    local tmp
    tmp=$(mktemp -d)
    download "${url}" "${tmp}/trufflehog.tar.gz"
    tar -xzf "${tmp}/trufflehog.tar.gz" -C "${tmp}" trufflehog
    install -m 755 "${tmp}/trufflehog" "${target}"
    rm -rf "${tmp}"
}

# ── Gitleaks ────────────────────────────────────────────────────────

install_gitleaks() {
    local target="${SCANNER_TOOLS_DIR}/bin/gitleaks"
    if skip_if_present "${target}"; then return 0; fi

    # Gitleaks asset arch is x64 / arm64 (not amd64).
    local gl_arch
    case "${ARCH}" in
        amd64) gl_arch="x64" ;;
        arm64) gl_arch="arm64" ;;
    esac

    local url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${OS}_${gl_arch}.tar.gz"
    local tmp
    tmp=$(mktemp -d)
    download "${url}" "${tmp}/gitleaks.tar.gz"
    tar -xzf "${tmp}/gitleaks.tar.gz" -C "${tmp}" gitleaks
    install -m 755 "${tmp}/gitleaks" "${target}"
    rm -rf "${tmp}"
}

# ── Retire.js (npm package — needs Node.js) ─────────────────────────

install_retire() {
    local target="${SCANNER_TOOLS_DIR}/bin/retire"
    if skip_if_present "${target}"; then return 0; fi

    if ! command -v npm >/dev/null 2>&1; then
        echo "   WARN: npm not on PATH — skipping retire.js (RetireEngine will"
        echo "         degrade to 'skipped' at runtime). Install Node.js to enable."
        return 0
    fi
    # Install into the tools dir (self-contained prefix) and symlink the
    # bin so it lands on PATH alongside the other downloaded tools.
    npm install --prefix "${SCANNER_TOOLS_DIR}/retire-pkg" retire@latest >/dev/null 2>&1 \
        || { echo "   WARN: 'npm install retire' failed — skipping"; return 0; }
    ln -sf "${SCANNER_TOOLS_DIR}/retire-pkg/node_modules/.bin/retire" "${target}"
}

# ── Nuclei (bounded DAST — first active scanner) ────────────────────

install_nuclei() {
    local target="${SCANNER_TOOLS_DIR}/bin/nuclei"
    if skip_if_present "${target}"; then return 0; fi

    # Nuclei ships a ZIP (not tar.gz); asset arch is amd64 / arm64.
    local url="https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_${OS}_${ARCH}.zip"
    local tmp
    tmp=$(mktemp -d)
    download "${url}" "${tmp}/nuclei.zip"
    unzip -q -o "${tmp}/nuclei.zip" nuclei -d "${tmp}"
    install -m 755 "${tmp}/nuclei" "${target}"
    rm -rf "${tmp}"

    # Best-effort: pre-fetch community templates so the first scan doesn't
    # block on (or fail) a GitHub download at runtime. Needs network at
    # build time; failure is non-fatal (nuclei retries at runtime, and
    # NUCLEI_OPTIONAL keeps the engine degradable).
    "${target}" -update-templates -disable-update-check >/dev/null 2>&1 \
        || echo "   WARN: nuclei template pre-fetch failed (will retry at runtime)"
}

# ── CodeQL CLI + standard library ──────────────────────────────────

install_codeql() {
    local target_dir="${SCANNER_TOOLS_DIR}/codeql"
    if skip_if_present "${target_dir}/codeql"; then return 0; fi

    # CodeQL ships one bundle that includes the CLI and all the standard
    # query libraries (Java/Python/JS/Go/...). The bundle is ~1.2 GB.
    local platform
    case "${OS}-${CODEQL_ARCH}" in
        linux-x64)    platform="linux64" ;;
        linux-arm64)  platform="linux64" ;;     # CodeQL doesn't ship arm64 yet — emulation works
        darwin-x64)   platform="osx64" ;;
        darwin-arm64) platform="osx64" ;;
    esac
    local url="https://github.com/github/codeql-action/releases/download/codeql-bundle-v${CODEQL_VERSION}/codeql-bundle-${platform}.tar.gz"
    local tmp
    tmp=$(mktemp -d)
    download "${url}" "${tmp}/codeql.tar.gz"
    tar -xzf "${tmp}/codeql.tar.gz" -C "${SCANNER_TOOLS_DIR}"
    # Bundle extracts to ${SCANNER_TOOLS_DIR}/codeql/
    # Sanity-check
    if [ ! -x "${target_dir}/codeql" ]; then
        echo "ERROR: codeql CLI not found at ${target_dir}/codeql after extract"
        rm -rf "${tmp}"
        exit 1
    fi
    # Symlink into bin/ so install-tools.sh consumers find it on PATH
    ln -sf "${target_dir}/codeql" "${SCANNER_TOOLS_DIR}/bin/codeql"
    rm -rf "${tmp}"
}

# ── SpotBugs ─────────────────────────────────────────────────────────

install_spotbugs() {
    local target_dir="${SCANNER_TOOLS_DIR}/spotbugs"
    if skip_if_present "${target_dir}/bin/spotbugs"; then return 0; fi

    local url="https://github.com/spotbugs/spotbugs/releases/download/${SPOTBUGS_VERSION}/spotbugs-${SPOTBUGS_VERSION}.tgz"
    local tmp
    tmp=$(mktemp -d)
    download "${url}" "${tmp}/spotbugs.tgz"
    tar -xzf "${tmp}/spotbugs.tgz" -C "${tmp}"
    rm -rf "${target_dir}"
    mv "${tmp}/spotbugs-${SPOTBUGS_VERSION}" "${target_dir}"
    chmod +x "${target_dir}/bin/spotbugs"
    ln -sf "${target_dir}/bin/spotbugs" "${SCANNER_TOOLS_DIR}/bin/spotbugs"
    rm -rf "${tmp}"
}

# ── Find-Sec-Bugs plugin ────────────────────────────────────────────

install_findsecbugs() {
    local target="${SCANNER_TOOLS_DIR}/lib/findsecbugs-plugin.jar"
    if skip_if_present "${target}"; then return 0; fi

    # Find-Sec-Bugs publishes plugin JARs to Maven Central — GitHub
    # releases on this project are tag-only (no assets attached).
    local url="https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/${FINDSECBUGS_VERSION}/findsecbugs-plugin-${FINDSECBUGS_VERSION}.jar"
    download "${url}" "${target}"
}

# ── OWASP Dependency-Check ──────────────────────────────────────────

install_dependency_check() {
    local target_dir="${SCANNER_TOOLS_DIR}/dependency-check"
    if skip_if_present "${target_dir}/bin/dependency-check.sh"; then return 0; fi

    local url="https://github.com/dependency-check/DependencyCheck/releases/download/v${DEPENDENCY_CHECK_VERSION}/dependency-check-${DEPENDENCY_CHECK_VERSION}-release.zip"
    local tmp
    tmp=$(mktemp -d)
    download "${url}" "${tmp}/dc.zip"
    # Distribution ships as a ZIP — toolchain image must have `unzip`.
    if ! command -v unzip >/dev/null 2>&1; then
        echo "ERROR: 'unzip' not on PATH but Dependency-Check ships as .zip"
        rm -rf "${tmp}"
        exit 1
    fi
    unzip -q "${tmp}/dc.zip" -d "${tmp}"
    rm -rf "${target_dir}"
    # The zip extracts to a folder literally named "dependency-check"
    # (no version suffix, unlike spotbugs which uses spotbugs-X.Y.Z).
    mv "${tmp}/dependency-check" "${target_dir}"
    chmod +x "${target_dir}/bin/dependency-check.sh"
    ln -sf "${target_dir}/bin/dependency-check.sh" \
        "${SCANNER_TOOLS_DIR}/bin/dependency-check"
    rm -rf "${tmp}"
}

# ── codebase-memory-mcp ─────────────────────────────────────────────
# Local code knowledge graph — PRIMARY call-graph source for the AI
# engine's Java scope (see docs/features/ai-call-graph-providers.md).
# Standard (non-UI) build; Linux ships a fully-static "-portable" variant
# that runs on older glibc. We verify the published SHA256 checksum.
install_codebase_memory() {
    local target="${SCANNER_TOOLS_DIR}/bin/codebase-memory-mcp"
    if skip_if_present "${target}"; then return 0; fi

    local portable=""
    [ "${OS}" = "linux" ] && portable="-portable"
    local archive="codebase-memory-mcp-${OS}-${ARCH}${portable}.tar.gz"
    local base="https://github.com/DeusData/codebase-memory-mcp/releases/download/v${CODEBASE_MEMORY_VERSION}"
    local tmp
    tmp=$(mktemp -d)
    download "${base}/${archive}" "${tmp}/${archive}"

    # Checksum verify — the release ships checksums.txt alongside assets.
    download "${base}/checksums.txt" "${tmp}/checksums.txt"
    local expected
    expected=$(grep "${archive}" "${tmp}/checksums.txt" | awk '{print $1}')
    if [ -n "${expected}" ]; then
        local actual
        actual=$(sha256sum "${tmp}/${archive}" | awk '{print $1}')
        if [ "${expected}" != "${actual}" ]; then
            echo "ERROR: codebase-memory-mcp checksum mismatch (want ${expected}, got ${actual})"
            rm -rf "${tmp}"
            exit 1
        fi
    fi

    tar -xzf "${tmp}/${archive}" -C "${tmp}" codebase-memory-mcp
    install -m 755 "${tmp}/codebase-memory-mcp" "${target}"
    rm -rf "${tmp}"
}

# ── Run ─────────────────────────────────────────────────────────────

echo ">> trivy ${TRIVY_VERSION}"
install_trivy

echo ">> trufflehog ${TRUFFLEHOG_VERSION}"
install_trufflehog

echo ">> codeql ${CODEQL_VERSION}"
install_codeql

echo ">> spotbugs ${SPOTBUGS_VERSION}"
install_spotbugs

echo ">> find-sec-bugs ${FINDSECBUGS_VERSION}"
install_findsecbugs

echo ">> dependency-check ${DEPENDENCY_CHECK_VERSION}"
install_dependency_check

echo ">> gitleaks ${GITLEAKS_VERSION}"
install_gitleaks

echo ">> nuclei ${NUCLEI_VERSION}"
install_nuclei

echo ">> retire.js (npm latest)"
install_retire

echo ">> codebase-memory-mcp ${CODEBASE_MEMORY_VERSION}"
install_codebase_memory

cat <<EOF

✓ Done. Tools installed under ${SCANNER_TOOLS_DIR}

  Binaries:  ${SCANNER_TOOLS_DIR}/bin/{trivy,trufflehog,gitleaks,nuclei,retire,codeql,spotbugs,dependency-check,codebase-memory-mcp}
  Plugin:    ${SCANNER_TOOLS_DIR}/lib/findsecbugs-plugin.jar

To use them from this shell, source the matching env file:

  source $(cd "$(dirname "$0")" && pwd)/env.sh

Or set in your environment:
  TRIVY_BINARY=${SCANNER_TOOLS_DIR}/bin/trivy
  TRUFFLEHOG_BINARY=${SCANNER_TOOLS_DIR}/bin/trufflehog
  GITLEAKS_BINARY=${SCANNER_TOOLS_DIR}/bin/gitleaks
  NUCLEI_BINARY=${SCANNER_TOOLS_DIR}/bin/nuclei
  RETIRE_BINARY=${SCANNER_TOOLS_DIR}/bin/retire
  CODEQL_BINARY=${SCANNER_TOOLS_DIR}/bin/codeql
  SPOTBUGS_BINARY=${SCANNER_TOOLS_DIR}/bin/spotbugs
  SPOTBUGS_FINDSECBUGS_JAR=${SCANNER_TOOLS_DIR}/lib/findsecbugs-plugin.jar
  DEPENDENCY_CHECK_BINARY=${SCANNER_TOOLS_DIR}/bin/dependency-check
  MEMORY_GRAPH_BINARY=${SCANNER_TOOLS_DIR}/bin/codebase-memory-mcp
EOF
