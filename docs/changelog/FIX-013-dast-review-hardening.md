# DAST 子系统上线前对抗式审查修复

- **编号:** FIX-013
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** Bug修复(上线前硬化)
- **关联:** [FEAT-034](FEAT-034-dast-nuclei-engine.md)~[FEAT-037](FEAT-037-dast-sqlmap-engine.md)、[dast-console-api](../api/dast-console-api.md)

## 需求背景

DAST 子系统(FEAT-033~037)全程只有 stub 单测,从未在真 docker.sock + 真靶子上跑过。上真 infra 前做了一次对抗式代码审查,专抓"过 stub、挂真环境"的 bug。审查出 7 条,修了其中 5 条会导致真扫描失败/静默丢结果/孤儿资源的。

## 技术实现(逐条)

1. **[HIGH] sqlmap `--crawl=0` 静默丢确认注入**(`dast/sqlmap.py`):sqlmap 仅在 crawl/多目标模式写 `--results-file`;crawl=0 时确认的注入永不落 CSV → 报 0 结果(违反 CLAUDE.md 引擎规则 §6 / FIX-007 不静默跳过)。修:引擎内 crawl 夹到 `max(1, crawl)` + operator 设 0 时告警。tripwire:`test_sqlmap.py::test_crawl_zero_clamped_to_one`。

2. **[MEDIUM] ZAP 超时泄漏报告文件**(`dast/zap.py`):`timeout` 分支在 `try/finally` 之前 return,uuid 命名的报告文件在共享卷里永不清理、逐次累积。修:重构成单 `try/finally` 覆盖 runner 调用,任何出口(含超时)都 unlink。

3. **[HIGH landmine] 共享卷名不确定 → 静默丢全部报告**(`docker-compose.yml`):`DAST_WORK_VOLUME` 硬编码 `gitlab-scanner_dast-work`,但 compose 实际卷名带 `COMPOSE_PROJECT_NAME` 前缀(=checkout 目录名/`-p`)。名字对不上时 `docker run -v` 会静默新建空卷,ZAP 写进去、scanner 读不到 → 每次扫描恒 0 结果、与"干净靶子"无法区分。修:compose 给卷显式 `name: gitlab-scanner_dast-work`,不受 project 前缀影响,与配置默认值恒一致。

4. **[MEDIUM] 跨容器 UID 卷权限**(`backend/Dockerfile`):sibling 容器以自身 uid 写共享卷,scanner uid 未必一致 → 可能 permission denied。缓解:`chmod 0777 /var/cache/dast`(空卷首挂继承此权限,任意 uid 可写)。列为首次实机验证点。

5. **[MEDIUM] `dast_runs` 无崩溃/取消恢复**(`dast/runner.py` + `main.py`):`CancelledError`(进程关停/reload)未捕获 → 孤儿 `running` 行;且无 sweeper(不同于 scan_runs)。修:① `run_dast_scan` 捕获 `CancelledError` 在 finally 收敛行为 `interrupted`(FIX-006 单出口)② 启动对账 `reconcile_interrupted_dast_runs` 把残留 `running` → `interrupted`(FIX-009)。tripwire:`test_runner.py::test_reconcile_interrupted_dast_runs`。

6. **[LOW] 逐引擎未隔离**(`dast/runner.py`):引擎循环是裸 `for`,一个引擎抛非预期异常(如坏二进制路径 `PermissionError`)会中止整 run 并跳过后续引擎。修:每引擎 `try/except` 隔离,失败记 `engine_error` 继续;`CancelledError` 例外(向上传播)。tripwire:`test_runner.py::test_one_engine_crash_isolated_others_still_run`。

**未修(记录为已知约束)**:审查 #6(scope 中途撤销不停在跑引擎)判为 by-design,记入 [features/dast-target-scope.md](../features/dast-target-scope.md) 已知约束节。

## 验证方式

```bash
cd backend && pytest app/tests/services/dast/
# +3 回归 tripwire;全量 1232 passed
```

上线前仍需真机验证(共享卷可读写、UID 权限、docker.sock GID),见 [features/dast-target-scope.md](../features/dast-target-scope.md) 验证点 + `scripts/dev_dast_smoke.sh`。
