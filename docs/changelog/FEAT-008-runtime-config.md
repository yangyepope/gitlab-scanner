# 运行时可配置(平台可改配置,热加载)

- **编号:** FEAT-008
- **日期:** 2026-07-03
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** DISC-003(P1:GitLab token / 配置未暴露控制台)

## 需求背景

security-platform(内部管理控制台)此前只能读 KPI,不能改配置。所有配置(GitLab token、
引擎开关、AI 模型、超时…)都是启动时从 `.env` 读进 `settings` 单例,改任何一项都要改 `.env`
+ 重启容器。本功能让平台通过 admin API **读/改**配置,scanner **不重启**即生效(内部平台,
明文存储、明文展示,不做脱敏)。

## 讨论过程

三种存储/生效方案(见对话):
1. **存 DB + 热加载(选中)** — 平台改完写 `app_config` 表,setattr 回 `settings` 单例并
   使 RealScanner 单例失效,下次扫描重建引擎读新值。无需重启,也无需改每个引擎构造器。
2. 存 DB 但重启生效 — 实现简单但每次改配置要重启,否决。
3. 只读展示当前配置 — 不满足"可配置"诉求,否决。

**热加载关键杠杆**:探查发现全项目无 import 期捕获,配置只在**构造期**冻结(引擎在
`RealScanner._build_default_engines` 里构造一次,RealScanner 是进程单例)。因此只需在
配置写入后 (a) setattr 回 `settings`,(b) 清空 `main.py` 的 `_real` box,下次扫描自然
重建引擎、重新读 `settings` —— 比逐个改引擎构造器省得多。少数 per-scan/per-request 读取的
字段(`SCANNER_ADMIN_TOKEN`、review flags 等)setattr 后立即生效。启动期读取且重建无效的
字段(DB URL / HOST/PORT / LOG_LEVEL / MANIFEST_PATH / WEBHOOK_SECRET)标记 `requires_restart`。

## 技术实现

- **表 `app_config`**(`db/models.py` `AppConfigRow`):稀疏 key/value(JSON)/updated_at/updated_by。
  迁移 `backend/app/db/migrations/versions/d4a9c2f1e7b8_add_app_config_and_scan_engine_runs.py`。
- **`app/services/config_store.py`**:`CONFIGURABLE` 白名单(key→category)+ `_RESTART_KEYS`;
  `_coerce`(用 `Settings.model_fields[key]` 的注解 + 约束元数据做 pydantic 校验)、
  `apply_to_settings`、`load_overrides`、`apply_startup_overrides`、`set_overrides`(全量校验后
  才写,all-or-nothing)、`delete_override`、`describe`。
- **`main.py`**:`_build_default_scanner` 改为返回 `(fn, invalidate)`,`invalidate` 清空 `_real`
  box;`app.state.invalidate_scanner` 暴露;`_lifespan` 在启动时 `apply_startup_overrides`。
- **`api/routes/admin.py`**:`GET /admin/config`、`PUT /admin/config`(写库→应用→invalidate)、
  `DELETE /admin/config/{key}`。

## 验证方式

```bash
cd backend && pytest app/tests/services/test_config_store.py app/tests/api/test_admin_config_cost.py
```

覆盖:类型/约束/未知 key 校验、all-or-nothing、restart 标记、setattr 生效、invalidate 被调用、
GET 反映 is_overridden、DELETE 回落 + 二次 404、启动期加载。手动:`curl -X PUT
/api/admin/config -H 'X-Admin-Token: …' -d '{"updates":{"AI_ENGINE_VERIFY":true}}'` →
`curl GET /api/admin/config` 确认 value 变化。
