"""Scan engines — produce findings from local code per ADR-0012 §5.

Each engine implements roughly the same contract:
  - constructor wires config (rules, timeout, etc)
  - `scan(code_root, *, service_name) -> ScanResult` never raises
  - ScanResult carries status flag + list[FindingInput]

Modules:
  - _base:        shared subprocess runner + ScanResult / SubprocessRunner
  - semgrep:      subprocess wrapper for `semgrep` CLI
  - trivy:        subprocess wrapper for `trivy fs` CLI (CVE + IaC + secrets)
  - codeql:       subprocess wrapper for `codeql database analyze` (security suite)
  - codeql_database: shared CodeQL DB builder (used by codeql + ai/codeql_provider)
  - java_build:   shared Java compile runner (used by spotbugs + future SCA)
  - spotbugs:     subprocess wrapper for `spotbugs` CLI (Java bytecode + Find-Sec-Bugs)
  - ai:           Claude + AgentSkills for SAST-weak categories
"""
from ._base import (
    RunnerResult,
    ScanResult,
    ScanStatus,
    SubprocessRunner,
    default_runner,
)
from .ai import (
    AI_ENGINE_NAME,
    AIClient,
    AIEngine,
    AnthropicAIClient,
    CompletionResult,
    HuntCategory,
)
from .bandit import (
    ENGINE_NAME as BANDIT_ENGINE_NAME,
    BanditEngine,
)
from .codeql import (
    ENGINE_NAME as CODEQL_ENGINE_NAME,
    CodeQLEngine,
)
from .codeql_database import CodeQLDatabaseBuilder
from .dependency_check import (
    ENGINE_NAME as DEPENDENCY_CHECK_ENGINE_NAME,
    DependencyCheckEngine,
)
from .gitleaks import (
    ENGINE_NAME as GITLEAKS_ENGINE_NAME,
    GitleaksEngine,
)
from .java_build import JavaBuildRunner
from .retire import (
    ENGINE_NAME as RETIRE_ENGINE_NAME,
    RetireEngine,
)
from .semgrep import (
    ENGINE_NAME as SEMGREP_ENGINE_NAME,
    SemgrepEngine,
)
from .spotbugs import (
    ENGINE_NAME as SPOTBUGS_ENGINE_NAME,
    SpotBugsEngine,
)
from .trivy import (
    ENGINE_NAME as TRIVY_ENGINE_NAME,
    TrivyEngine,
)
from .trufflehog import (
    ENGINE_NAME as TRUFFLEHOG_ENGINE_NAME,
    TrufflehogEngine,
)

__all__ = [
    "AI_ENGINE_NAME",
    "AIClient",
    "AIEngine",
    "AnthropicAIClient",
    "BANDIT_ENGINE_NAME",
    "BanditEngine",
    "CODEQL_ENGINE_NAME",
    "CodeQLDatabaseBuilder",
    "CodeQLEngine",
    "CompletionResult",
    "DEPENDENCY_CHECK_ENGINE_NAME",
    "DependencyCheckEngine",
    "GITLEAKS_ENGINE_NAME",
    "GitleaksEngine",
    "HuntCategory",
    "JavaBuildRunner",
    "RETIRE_ENGINE_NAME",
    "RetireEngine",
    "RunnerResult",
    "SEMGREP_ENGINE_NAME",
    "SPOTBUGS_ENGINE_NAME",
    "ScanResult",
    "ScanStatus",
    "SemgrepEngine",
    "SpotBugsEngine",
    "SubprocessRunner",
    "TRIVY_ENGINE_NAME",
    "TRUFFLEHOG_ENGINE_NAME",
    "TrivyEngine",
    "TrufflehogEngine",
    "default_runner",
]
