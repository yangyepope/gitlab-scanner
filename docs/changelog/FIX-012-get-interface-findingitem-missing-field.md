# 修复 GET /interfaces/{id} 对有 findings 的接口 500(FindingItem 漏传必填字段)+ 读模型暴露 human_locked

- **编号:** FIX-012
- **日期:** 2026-07-09
- **状态:** 已完成
- **类型:** Bug修复
- **关联:** [BUG-005](../bugs/BUG-005-get-interface-findingitem-missing-field.md) · 功能文档 [project-understanding.md](../features/project-understanding.md)

## 需求背景

security-platform 控制台接入「项目理解(D)」时,接口详情页(画像编辑入口)对挂有 findings 的接口报 502(scanner 500)。同时前端画像面板需要展示「已锁定 / AI 托管」状态,但列表/详情读模型没暴露 `human_locked`。

## 技术实现

`backend/app/api/routes/admin.py`:

1. **Bug 修复(FindingItem 漏字段)**:`get_interface` 构造关联 findings 的 `FindingItem` 时补传 `last_seen_scan_run_id=f.last_seen_scan_run_id`(该字段在模型上必填、无默认;`list_findings` 早已传,唯独此处漏)。根因与防线见 [BUG-005](../bugs/BUG-005-get-interface-findingitem-missing-field.md)。

2. **读模型暴露 human_locked**(启用前端锁定 UI):`InterfaceItem` 增加 `human_locked: bool = False`,并在两个构造点填充(列表 `list_interfaces` 的 `r.human_locked`、详情 `get_interface` 的 `iface.human_locked`)。加性字段,旧消费者不受影响;`ServiceInterfaceRow.human_locked` 列早已存在(PUT 画像时写入)。

## 验证方式

- `pytest app/tests/api/test_admin_project_understanding.py` —— 新增 tripwire `test_get_interface_with_findings_serializes`(先红后绿)+ 既有画像/profile/ai-context 用例全绿(5 passed)。
- `pytest app/tests/api/`(100 passed)—— human_locked 加性字段未破坏既有断言。
- 端到端:经 security-platform 代理 `PUT /interfaces/{id}` 自动置 `human_locked:true`、列表读回带 human_locked。（`GET /interfaces/{id}` 需重建运行中的 scanner 镜像后生效——运行容器为镜像内代码,非实时挂载。）
