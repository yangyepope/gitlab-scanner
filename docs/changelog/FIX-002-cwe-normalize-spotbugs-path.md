# 跨引擎互证身份字段失效:CWE 补零不一致 + spotbugs 包路径

- **编号:** FIX-002
- **日期:** 2026-07-02
- **状态:** 已完成
- **类型:** Bug修复
- **关联:** [DISC-003](DISC-003-optimization-assessment.md) P0、ADR-0016、[finding-corroboration](../features/finding-corroboration.md)

## 需求背景

DISC-003 P0:aam-parent 625 条 finding 互证 `cross_type=0`。排查确认两个**身份字段格式缺陷**:

1. **CWE 补零不一致**:CodeQL SARIF tag 产出 `CWE-022`,Trivy/AI/semgrep 产出 `CWE-22`——互证签名按字符串比较,同一 CWE 永不相等。
2. **spotbugs `file_path` 是包路径**(`com/x/A.java`),而所有下游(互证签名、L2 接口归因、复核 pass 可达性索引)都按**仓库相对路径**匹配 → spotbugs finding 永远配不上任何东西,复核时代码窗口也读不到文件。

## 讨论过程(诊断修正)

用 SQL 预演"归一化后能配出多少组":**0 对**——即便文件尾段匹配 + 不限行距。结论修正:aam-parent 上 `cross_type=0` **主要是真实状态**(各引擎各报各的,与复核判 26/27 误报互为印证),两个格式缺陷是"未来真共址时也配不上"的**潜伏缺陷**。因此本修复定位为**预防性 + 修正 spotbugs 归因**,不承诺立刻提升 cross_type(文档如实记录,不夸大)。

顺带发现新缺口(记入 DISC-003 P1,单独处理):**镜像无 `alembic.ini`、生产 PG 无 `alembic_version` 表**——schema 靠 `create_all`,迁移从未在生产执行过。

## 技术实现

- `services/findings/writer.py`:新增 `normalize_cwe()`(`CWE-022`/`cwe-089`/裸 `89` → `CWE-<int>`;不合形态原样保留),在 `upsert_finding` **插入与更新两条路径**统一应用——唯一写入口,重扫自愈。
- `services/engines/spotbugs.py`:新增 `_resolve_package_paths()`——rglob 索引 code_root 下 `*.java`,包路径唯一后缀匹配 → 改写为仓库相对路径;歧义(同包多模块)/缺失保留原值并 log,不瞎猜。
- `db/migrations/versions/b7e2c1a9d4f0_normalize_finding_cwe_ids.py`:存量数据归一化(Python 行级,SQLite/PG 通用;downgrade 为 no-op——补零是引擎格式噪音,无需恢复)。
- 生产库因 alembic 未接管(见上),存量修复以等价 SQL 执行(`UPDATE ... where cwe_id ~ '^CWE-0[0-9]+$'`,幂等);迁移文件供 alembic 管理的库使用。

## 根因沉淀

跨引擎**身份字段**(参与 dedup/互证/归因匹配的 `file_path` / `cwe_id`)必须在**唯一写入口归一化**,引擎适配层必须产出仓库相对路径——已写入 CLAUDE.md 第三层《扫描引擎(插件)》规则。

## 验证方式

```bash
cd backend
pytest app/tests/services/findings/ app/tests/services/engines/test_spotbugs.py  # 83 passed
pytest   # 907 passed(全量)
```

实际行为(生产 PG + 新镜像容器):
- 修复前 `cwe_id ~ '^CWE-0'` 8 行 → 修复后 **0 行**,codeql 现为 `CWE-22`;
- 容器内重算 aam-parent 互证:`findings=625 cross_type=0`(与预演一致,见讨论过程);
- 新镜像 healthz ok。spotbugs 路径修复在下次扫描生效(旧 2 行 dedup_key 含旧路径,将随重扫替换)。

## 影响范围

- 写入口归一化对所有引擎生效;`normalize_cwe` 不改变非 CWE 形态字符串。
- spotbugs 仅路径改写,规则/severity 不变;歧义路径保守保留。
- 无接口变更;迁移文件新增(对生产暂为 no-op,等 alembic 接管)。
