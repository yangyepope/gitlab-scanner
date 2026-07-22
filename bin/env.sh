# Source this file (don't run it) to export all *_BINARY / *_JAR
# paths the scanner expects for the OSS tools.
#
# Usage (local dev):
#   ./bin/install-tools.sh       # one-time
#   source bin/env.sh             # every shell
#   uvicorn app.main:app          # tools are now resolvable
#
# Docker:
#   The Dockerfile ENV-blocks the same values so this file isn't
#   needed inside the container.

# Resolve scanner tools dir — override by exporting before sourcing.
: "${SCANNER_TOOLS_DIR:=/opt/scanner-tools}"
export SCANNER_TOOLS_DIR

# Add bin/ to PATH (idempotent — only prepend if not already there).
case ":${PATH}:" in
    *":${SCANNER_TOOLS_DIR}/bin:"*) ;;
    *) export PATH="${SCANNER_TOOLS_DIR}/bin:${PATH}" ;;
esac

# Per-tool binary paths. Settings.py reads these via $TRIVY_BINARY etc.
# Absolute paths are belt-and-suspenders against PATH munging.
export TRIVY_BINARY="${SCANNER_TOOLS_DIR}/bin/trivy"
export TRUFFLEHOG_BINARY="${SCANNER_TOOLS_DIR}/bin/trufflehog"
export GITLEAKS_BINARY="${SCANNER_TOOLS_DIR}/bin/gitleaks"
export NUCLEI_BINARY="${SCANNER_TOOLS_DIR}/bin/nuclei"
export RETIRE_BINARY="${SCANNER_TOOLS_DIR}/bin/retire"
export CODEQL_BINARY="${SCANNER_TOOLS_DIR}/bin/codeql"
export SPOTBUGS_BINARY="${SCANNER_TOOLS_DIR}/bin/spotbugs"
export SPOTBUGS_FINDSECBUGS_JAR="${SCANNER_TOOLS_DIR}/lib/findsecbugs-plugin.jar"
export DEPENDENCY_CHECK_BINARY="${SCANNER_TOOLS_DIR}/bin/dependency-check"
export MEMORY_GRAPH_BINARY="${SCANNER_TOOLS_DIR}/bin/codebase-memory-mcp"

# Semgrep + Bandit are installed via pip into the project's venv; honor
# whatever PATH resolution finds. Only override if a custom path is needed.
: "${SEMGREP_BINARY:=semgrep}"
: "${BANDIT_BINARY:=bandit}"
export SEMGREP_BINARY BANDIT_BINARY

# Java build tooling. JDK / mvn / gradle ship via apt/brew rather than
# install-tools.sh; the scanner only needs the binary name on PATH.
: "${JAVA_BUILD_MAVEN_BINARY:=mvn}"
: "${JAVA_BUILD_GRADLE_BINARY:=gradle}"
export JAVA_BUILD_MAVEN_BINARY JAVA_BUILD_GRADLE_BINARY

# Sanity warning when a tool is expected but missing — helpful during
# first run after a fresh checkout. Doesn't fail; the scanner's
# *_OPTIONAL flags handle absence gracefully.
_scanner_warn_missing() {
    local label="$1" path="$2"
    if [ ! -e "${path}" ]; then
        printf "  ⚠ %s not found at %s — engine will be skipped\n" "${label}" "${path}" >&2
    fi
}

if [ "${SCANNER_ENV_QUIET:-0}" != "1" ]; then
    echo "scanner-tools env loaded from ${SCANNER_TOOLS_DIR}"
    _scanner_warn_missing "trivy" "${TRIVY_BINARY}"
    _scanner_warn_missing "trufflehog" "${TRUFFLEHOG_BINARY}"
    _scanner_warn_missing "gitleaks" "${GITLEAKS_BINARY}"
    _scanner_warn_missing "nuclei" "${NUCLEI_BINARY}"
    _scanner_warn_missing "retire" "${RETIRE_BINARY}"
    _scanner_warn_missing "codeql" "${CODEQL_BINARY}"
    _scanner_warn_missing "spotbugs" "${SPOTBUGS_BINARY}"
    _scanner_warn_missing "findsecbugs jar" "${SPOTBUGS_FINDSECBUGS_JAR}"
    _scanner_warn_missing "dependency-check" "${DEPENDENCY_CHECK_BINARY}"
    _scanner_warn_missing "codebase-memory-mcp" "${MEMORY_GRAPH_BINARY}"
fi
unset -f _scanner_warn_missing
