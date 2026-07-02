#!/usr/bin/env bash
#
# check-tool-updates.sh — compare pinned tool versions in install-tools.sh
# against upstream latest releases. Prints a status table.
#
# Exits 0 if all current, exits 1 if any pin is behind (useful for CI).
#
# Usage:
#   ./bin/check-tool-updates.sh
#
# Renovate (per ADR-0018) handles auto-PRs for these pins; this script
# is the manual / scriptable fallback for "is anything stale right now".
#
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
INSTALL_SH="${SCRIPT_DIR}/install-tools.sh"

if [ ! -f "${INSTALL_SH}" ]; then
    echo "ERROR: install-tools.sh not found at ${INSTALL_SH}" >&2
    exit 2
fi

# Pull current pinned version from a `*_VERSION="${*_VERSION:-X.Y.Z}"` line.
current_version() {
    local var_name="$1"
    grep -E "^${var_name}=" "${INSTALL_SH}" \
        | sed -E "s/.*${var_name}:-([^}]+).*/\1/" \
        | head -1
}

# Latest release tag from a github repo. Strips leading "v" if present.
github_latest() {
    local repo="$1"
    local prefix="${2:-}"   # e.g. "codeql-bundle-v" for the codeql case
    local tag
    if [ -n "${prefix}" ]; then
        # Find latest tag starting with prefix. Tolerate optional whitespace
        # after the colon — GitHub API formatting is inconsistent.
        tag=$(curl -s "https://api.github.com/repos/${repo}/releases?per_page=30" \
              | grep -oE "\"tag_name\":[[:space:]]*\"${prefix}[^\"]+\"" \
              | head -1 \
              | sed -E "s/\"tag_name\":[[:space:]]*\"${prefix}//;s/\"$//")
    else
        tag=$(curl -s "https://api.github.com/repos/${repo}/releases/latest" \
              | grep -oE '"tag_name":[[:space:]]*"[^"]+"' \
              | head -1 \
              | sed -E 's/"tag_name":[[:space:]]*"//;s/"$//;s/^v//')
    fi
    echo "${tag}"
}

# Latest Maven Central version for a group:artifact.
maven_latest() {
    local group="$1"
    local artifact="$2"
    local group_path=${group//./\/}
    curl -s "https://repo1.maven.org/maven2/${group_path}/${artifact}/maven-metadata.xml" \
        | grep -oE '<latest>[^<]+</latest>' \
        | head -1 \
        | sed -E 's/<latest>(.+)<\/latest>/\1/'
}

# ── Per-tool entries ─────────────────────────────────────────────

# Format: var_name | source | repo-or-coord | extra
declare -a tools=(
    "TRIVY_VERSION           |github|aquasecurity/trivy|"
    "TRUFFLEHOG_VERSION      |github|trufflesecurity/trufflehog|"
    "CODEQL_VERSION          |github|github/codeql-action|codeql-bundle-v"
    "SPOTBUGS_VERSION        |github|spotbugs/spotbugs|"
    "FINDSECBUGS_VERSION     |maven|com.h3xstream.findsecbugs:findsecbugs-plugin|"
    "DEPENDENCY_CHECK_VERSION|github|dependency-check/DependencyCheck|"
)

# ── Report ───────────────────────────────────────────────────────

stale_count=0
printf "%-26s %-12s %-12s %s\n" "TOOL" "PINNED" "LATEST" "STATUS"
printf "%-26s %-12s %-12s %s\n" "----" "------" "------" "------"

for entry in "${tools[@]}"; do
    IFS='|' read -r var source coord extra <<<"$(echo "${entry}" | tr -d ' ')"

    pinned=$(current_version "${var}")
    case "${source}" in
        github)
            latest=$(github_latest "${coord}" "${extra}")
            ;;
        maven)
            group=$(echo "${coord}" | cut -d: -f1)
            artifact=$(echo "${coord}" | cut -d: -f2)
            latest=$(maven_latest "${group}" "${artifact}")
            ;;
        *)
            latest="UNKNOWN"
            ;;
    esac

    if [ -z "${pinned}" ] || [ -z "${latest}" ]; then
        status="?? could not resolve"
    elif [ "${pinned}" = "${latest}" ]; then
        status="✓ current"
    else
        status="✗ behind"
        stale_count=$((stale_count + 1))
    fi

    printf "%-26s %-12s %-12s %s\n" "${var}" "${pinned}" "${latest}" "${status}"
done

echo
if [ "${stale_count}" -eq 0 ]; then
    echo "All ${#tools[@]} tools are current."
    exit 0
else
    echo "${stale_count} of ${#tools[@]} tools are behind. Bump the version in install-tools.sh and re-run install-tools.sh."
    exit 1
fi
