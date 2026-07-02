"""AI + AgentSkills scan engine — see ADR-0015 §4 + §9.

Hunts SAST-weak categories (API1-10 OWASP API Security Top 10 + crypto
+ known-FP drift). Complements Semgrep / CodeQL which handle pattern
based finds.
"""
from .categories import (
    CRYPTO_MISUSE,
    DEFAULT_CATEGORIES,
    HuntCategory,
    KNOWN_FP_DRIFT,
    OWASP_LLM_TOP10,
    OWASP_API01_BOLA,
    OWASP_API02_BROKEN_AUTHENTICATION,
    OWASP_API03_BOPLA,
    OWASP_API04_UNRESTRICTED_RESOURCE_CONSUMPTION,
    OWASP_API05_BFLA,
    OWASP_API06_SENSITIVE_BUSINESS_FLOWS,
    OWASP_API07_SSRF,
    OWASP_API08_SECURITY_MISCONFIGURATION,
    OWASP_API09_IMPROPER_INVENTORY,
    OWASP_API10_UNSAFE_CONSUMPTION,
)
from .client import (
    AIClient,
    AnthropicAIClient,
    ClaudeCliAIClient,
    CompletionResult,
    OpenAICompatibleAIClient,
    build_ai_client,
    parse_json_response,
)
from .codeql_provider import CodeQLCallGraphProvider
from .memory_call_graph_provider import MemoryCallGraphProvider
from .llm_usage_detection import detect_llm_usage
from .cross_service import CrossServiceResolver, CrossServiceTarget
from .engine import (
    ENGINE_NAME as AI_ENGINE_NAME,
    AIEngine,
)
from .scope import (
    CallGraphProvider,
    FallbackCallGraphProvider,
    InterfaceScope,
    LanguageAwareCallGraphProvider,
    ReachableMethod,
    StubCallGraphProvider,
    assemble_code_bundle,
    build_scope,
)
from .skills import (
    CATEGORY_DOMAINS,
    NullSkillLoader,
    SkillLoader,
    SkillRef,
    StaticSkillLoader,
    format_methodology_block,
)

__all__ = [
    "AI_ENGINE_NAME",
    "AIClient",
    "AIEngine",
    "AnthropicAIClient",
    "CATEGORY_DOMAINS",
    "CRYPTO_MISUSE",
    "CallGraphProvider",
    "ClaudeCliAIClient",
    "CodeQLCallGraphProvider",
    "CompletionResult",
    "CrossServiceResolver",
    "CrossServiceTarget",
    "DEFAULT_CATEGORIES",
    "FallbackCallGraphProvider",
    "HuntCategory",
    "InterfaceScope",
    "KNOWN_FP_DRIFT",
    "OWASP_LLM_TOP10",
    "LanguageAwareCallGraphProvider",
    "MemoryCallGraphProvider",
    "NullSkillLoader",
    "OWASP_API01_BOLA",
    "OWASP_API02_BROKEN_AUTHENTICATION",
    "OWASP_API03_BOPLA",
    "OWASP_API04_UNRESTRICTED_RESOURCE_CONSUMPTION",
    "OWASP_API05_BFLA",
    "OWASP_API06_SENSITIVE_BUSINESS_FLOWS",
    "OWASP_API07_SSRF",
    "OWASP_API08_SECURITY_MISCONFIGURATION",
    "OWASP_API09_IMPROPER_INVENTORY",
    "OWASP_API10_UNSAFE_CONSUMPTION",
    "OpenAICompatibleAIClient",
    "ReachableMethod",
    "SkillLoader",
    "SkillRef",
    "StaticSkillLoader",
    "StubCallGraphProvider",
    "assemble_code_bundle",
    "build_ai_client",
    "detect_llm_usage",
    "build_scope",
    "format_methodology_block",
    "parse_json_response",
]
