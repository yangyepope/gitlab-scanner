"""系统画像(system profile)——被扫描目标系统的系统级画像层。

一表聚合四维:框架(派生)/ 技术流程(派生+AI)/ 暴露面(引用 service_interfaces)
/ 风险点(引用 findings),外加 AI 叙述。作为扫描流水线末尾的一个阶段自动生成,
也支持 admin 端点手动重生成。见 docs/features/system-profile.md。
"""
from app.services.profiling.builder import ProfileResult, SystemProfileBuilder
from app.services.profiling.project_rollup import build_project_rollup
from app.services.profiling.version import PROFILE_VERSION, PROMPT_VERSION
from app.services.profiling.writer import (
    has_current_profile,
    upsert_system_profile,
)

__all__ = [
    "PROFILE_VERSION",
    "PROMPT_VERSION",
    "ProfileResult",
    "SystemProfileBuilder",
    "build_project_rollup",
    "has_current_profile",
    "upsert_system_profile",
]
