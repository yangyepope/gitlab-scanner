"""PROFILE_VERSION — 系统画像的 resume / 失效指纹(仿 risk CLASSIFY_VERSION)。

画像行以 (project, service, sha) 唯一,行本身即 resume 标记:某 sha 已有
**当前 generator_version** 的行 → 扫描阶段跳过重生成。指纹覆盖"生成逻辑"——
AI 提示词 + 确定性分层规则——任一改动即指纹变,旧画像自动失效、下次扫描重生成
(修了逻辑能触达已画像的 sha,不留旧逻辑双轨)。
"""
from __future__ import annotations

import hashlib

from app.services.profiling.framework import LAYER_RULES
from app.services.profiling.synth import SYSTEM_PROMPT

PROMPT_VERSION = "v2"

_LOGIC_FINGERPRINT = hashlib.sha256(
    "\x1f".join([
        PROMPT_VERSION,
        SYSTEM_PROMPT,
        repr(LAYER_RULES),
    ]).encode("utf-8")
).hexdigest()[:8]

# The service_system_profiles.generator_version resume key.
PROFILE_VERSION = f"{PROMPT_VERSION}+{_LOGIC_FINGERPRINT}"
