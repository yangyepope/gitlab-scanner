# 运行时详细流程图

> 本文档画出**已实现的代码**在各种典型场景下的行为。如果你想知道"开发者 push 一次代码会发生什么"，看这里。
>
> 配合 [scanner 架构图](01-scanner-architecture.md) 阅读。

---

## 场景 1：标准 push 事件（多 repo 模式）

最常见的路径。开发者推一个 commit 到某个独立 git repo 的某分支，扫描器接住后做了什么。

```mermaid
sequenceDiagram
    autonumber
    actor Dev as 开发者
    participant GL as GitLab
    participant API as webhook handler<br/>(api/routes/webhook)
    participant P as parser
    participant M as mapper
    participant MAN as Manifest
    participant C as ScanCoordinator
    participant S as Scanner (mock)

    Dev->>GL: git push feature/login
    Note over GL: 触发 webhook

    GL->>API: POST /api/webhook<br/>X-Gitlab-Token: <secret><br/>{push payload}

    Note over API: ① Token 校验
    API->>API: hmac.compare_digest(token, secret)
    Note over API: ② 解析 body
    API->>API: payload = await request.json()
    Note over API: ③ 翻译事件
    API->>P: parse_gitlab_webhook(payload)
    P->>P: object_kind == "push" → _parse_push
    P->>P: 抽 ref / after_sha / commits[]<br/>→ ChangeEvent.changed_files
    P-->>API: ChangeEvent
    Note over API: ④ 服务映射
    API->>M: map_to_services(event, manifest)
    M->>MAN: services_for_repo(repo_url)
    MAN-->>M: [Service(sts)]
    M->>M: 按 path_in_repo 过滤<br/>(多 repo 时 "." 匹配全部)
    M-->>API: [ServiceChange(sts, files=[Login.java, User.java])]
    Note over API: ⑤ 调度
    API->>C: await coordinator.submit(sc)
    Note over C: dedup_key 不存在 → 入队<br/>supersession_key 不存在 → 直接起
    C->>S: asyncio.create_task(scanner(sc))
    C-->>API: ScanTask(status=QUEUED)

    API-->>GL: 200 OK<br/>{status:"accepted", services_affected:1, ...}
    Note over GL: GitLab 立刻满意，不会重试

    par 后台异步
        S->>S: MOCK SCAN log
        S-->>C: 完成
        C->>C: task.status = COMPLETED
    end
```

**关键点：**
- HTTP 响应在第 ⑤ 步同步返回（task.submit 不等扫描完）
- 整个 1-5 步通常 < 50 ms
- 扫描在 S 那里异步跑，不阻塞 webhook

---

## 场景 2：Monorepo 一次 push 影响多个服务

```mermaid
sequenceDiagram
    autonumber
    actor Dev as 开发者
    participant GL as GitLab
    participant API as webhook handler
    participant M as mapper
    participant MAN as Manifest
    participant C as ScanCoordinator
    participant S as Scanner

    Dev->>GL: git push main<br/>（改了 services/a 和 services/b 两个目录）
    GL->>API: POST /api/webhook<br/>(push payload, changed_files 包含<br/>services/a/Foo.java<br/>services/b/Bar.java<br/>README.md)
    API->>M: map_to_services(event, manifest)
    M->>MAN: services_for_repo(mono.git)
    MAN-->>M: [svc-a, svc-b, shared]
    Note over M: 对每个候选按 path_in_repo 过滤
    M->>M: svc-a (path="services/a")<br/>→ scoped=[services/a/Foo.java]
    M->>M: svc-b (path="services/b")<br/>→ scoped=[services/b/Bar.java]
    M->>M: shared (path="shared")<br/>→ scoped=[]（无改动文件）
    M->>M: README.md 不属于任何服务 → 丢弃
    M-->>API: [ServiceChange(svc-a, ...), ServiceChange(svc-b, ...)]

    Note over API: 并发提交所有受影响的服务
    par 并行 submit
        API->>C: submit(ServiceChange svc-a)
        C-->>API: task_a
    and
        API->>C: submit(ServiceChange svc-b)
        C-->>API: task_b
    end

    API-->>GL: 200 OK<br/>{services_affected: 2,<br/>  tasks: [{svc-a, ...}, {svc-b, ...}]}

    par 后台异步并发
        C->>S: scanner(svc-a)
        and
        C->>S: scanner(svc-b)
    end
```

**关键点：**
- 一个 webhook → N 个 ScanTask
- 同 repo + 同 SHA + 不同 service.name → **不会去重**（dedup_key 含 service.name）
- 不同服务的扫描**并行**执行（不同 supersession_key）

---

## 场景 3：去重（dedup）—— 同 commit 被多次推

GitLab 偶尔会因网络重试或同时配置多个事件源（push + MR）导致同一 commit 被推两次。

```mermaid
sequenceDiagram
    autonumber
    participant GL as GitLab
    participant API as webhook handler
    participant C as ScanCoordinator
    participant S as Scanner

    Note over GL,S: 第一次：push 事件
    GL->>API: POST /webhook (push, after_sha=AAA)
    API->>C: submit(ServiceChange<sts, sha=AAA>)
    Note over C: dedup_key = "sts@AAA"<br/>不在 _seen_dedup → 入队
    C->>C: _seen_dedup.add("sts@AAA")
    C->>S: 异步起任务
    C-->>API: ScanTask(status=QUEUED)
    API-->>GL: 200 OK (accepted)

    Note over GL,S: 第二次：相同 SHA 又来（比如 GitLab 重试）
    GL->>API: POST /webhook (push, after_sha=AAA)
    API->>C: submit(ServiceChange<sts, sha=AAA>)
    Note over C: dedup_key = "sts@AAA"<br/>已存在 _seen_dedup → DEDUPED
    C-->>API: ScanTask(status=DEDUPED, finished_at=now)
    API-->>GL: 200 OK (accepted)<br/>但 scan_status=deduped

    Note over S: 扫描器只被调用一次
```

**关键点：**
- 第二次返回也是 200 ACK，避免 GitLab 误以为失败
- 返回里 `scan_status=deduped` 可以观察
- 重启会丢 dedup（设计上接受）

---

## 场景 4：超越（supersession）—— 开发者快速连续 push

```mermaid
sequenceDiagram
    autonumber
    participant GL as GitLab
    participant API as webhook handler
    participant C as ScanCoordinator
    participant S as Scanner

    Note over GL,S: T=0s 推 SHA-AAA
    GL->>API: POST /webhook (push feature/x, AAA)
    API->>C: submit(sc, sha=AAA)
    Note over C: supersession_key = "branch:repo@feature/x"<br/>不在 _active_by_key → 起任务
    C->>S: scanner(sc-AAA) 开始执行<br/>(预计 60 秒)
    C-->>API: ScanTask(QUEUED)
    API-->>GL: 200 OK

    Note over GL,S: T=2s 同一分支推新 SHA-BBB（覆盖了 AAA）
    GL->>API: POST /webhook (push feature/x, BBB)
    API->>C: submit(sc, sha=BBB)
    Note over C: dedup_key "sts@BBB" 不存在 → 继续<br/>supersession_key "branch:repo@feature/x" 已存在<br/>→ 取消旧任务
    C->>S: cancel(scanner sc-AAA)
    Note over S: 旧扫描器收到 CancelledError<br/>清理资源（temp file / 子进程）后退出
    C->>S: scanner(sc-BBB) 新任务开始
    C-->>API: ScanTask(QUEUED)
    API-->>GL: 200 OK

    Note over C: history 里：<br/>old.status = CANCELLED<br/>new.status = COMPLETED (扫完后)
```

**关键点：**
- 只对**同分支 / 同 MR**生效（不同分支并发）
- **main 分支不适用**（见场景 5）
- ScannerFn 必须**响应 CancelledError 并清理资源**（接口契约）

---

## 场景 5：main 分支永不取消（场景 4 的反面）

```mermaid
sequenceDiagram
    autonumber
    participant GL as GitLab
    participant API as webhook handler
    participant C as ScanCoordinator
    participant S as Scanner

    Note over GL,S: T=0s 合并 MR 进 main，触发 push to main
    GL->>API: POST /webhook (push main, AAA)
    API->>C: submit(sc, ref=main, sha=AAA)
    Note over C: is_main_branch_push = True<br/>→ supersession_key = None<br/>→ 绕过超越逻辑
    C->>S: scanner(sc-AAA) 跑全量扫
    C-->>API: ScanTask
    API-->>GL: 200 OK

    Note over GL,S: T=5s 又合一个 MR 进 main
    GL->>API: POST /webhook (push main, BBB)
    API->>C: submit(sc, ref=main, sha=BBB)
    Note over C: supersession_key = None<br/>→ 不查 _active_by_key<br/>→ 起新任务，旧的继续跑
    C->>S: scanner(sc-BBB) 也起来

    par 两个任务并行跑完
        S-->>C: sc-AAA 完成
        and
        S-->>C: sc-BBB 完成
    end

    Note over C: history 里：<br/>都 status = COMPLETED
```

**为什么 main 特殊：** main 上每个 commit 都代表"已上线代码"，每次都需要独立的完整安全档案。详见 ADR-0008。

---

## 场景 6：MR 事件（含 approval 子类型的过滤）

```mermaid
sequenceDiagram
    autonumber
    participant GL as GitLab
    participant API as webhook handler
    participant P as parser

    Note over GL: MR open / update / merge<br/>（这些是"改了代码"）
    GL->>API: POST /webhook (merge_request, action=open)
    API->>P: parse_gitlab_webhook
    P->>P: SCANNABLE_MR_ACTIONS 包含 "open" → 继续解析
    P->>P: 但 changed_files = None<br/>(GitLab webhook 不带文件清单)
    P-->>API: ChangeEvent
    API->>API: mapper.map_to_services<br/>→ ChangeEventNotEnrichedError
    API-->>GL: 200 OK<br/>{status:"deferred",<br/>  reason:"MR event needs file enrichment"}

    Note over GL: MR approved / unapproved<br/>（仅是审批操作，不改代码）
    GL->>API: POST /webhook (merge_request, action=approved)
    API->>P: parse_gitlab_webhook
    P->>P: SCANNABLE_MR_ACTIONS 不含 "approved"<br/>→ UnsupportedEventError
    P-->>API: 抛 UnsupportedEventError
    API-->>GL: 200 OK<br/>{status:"ignored",<br/>  reason:"merge_request action not scannable: 'approved'"}

    Note over GL: MR 评论 / Issue / Pipeline<br/>（完全不相关）
    GL->>API: POST /webhook (note / issue / pipeline)
    API->>P: parse_gitlab_webhook
    P->>P: object_kind 不是 push/merge_request<br/>→ UnsupportedEventError
    P-->>API: 抛 UnsupportedEventError
    API-->>GL: 200 OK<br/>{status:"ignored"}
```

**关键点：**
- MR `open/update/reopen/merge` → **deferred**（需要 GitLab API 获取 diff，Phase 2 实现）
- MR `approved/unapproved` 等审批 → **ignored**（不是代码变更）
- 其他 object_kind（issue/note/pipeline）→ **ignored**

---

## 场景 7：异常路径汇总

```mermaid
flowchart TB
    START([POST /api/webhook 进来]) --> AUTH{Token 校验}
    AUTH -- 错误 / 缺失 --> R403[403 Forbidden]
    AUTH -- OK --> JSON{解析 JSON}
    JSON -- 失败 --> R400[400 invalid JSON body]
    JSON -- OK --> PARSE{parse_gitlab_webhook}
    PARSE -- UnsupportedEventError --> R200_IGN1[200 {status:ignored,<br/>reason:unsupported}]
    PARSE -- MalformedPayloadError --> R200_IGN2[200 {status:ignored,<br/>reason:malformed}]
    PARSE -- OK --> MAP{map_to_services}
    MAP -- ChangeEventNotEnrichedError --> R200_DEF[200 {status:deferred,<br/>reason:MR enrichment}]
    MAP -- repo 不在 manifest --> R200_IGN3[200 {status:ignored,<br/>reason:repo not in manifest}]
    MAP -- OK 但 service_changes=[] --> R200_IGN4[200 {status:ignored,<br/>reason:no service matched}]
    MAP -- OK 有 ServiceChange --> SUB[for sc in service_changes:<br/>coordinator.submit(sc)]
    SUB --> R200_ACC[200 {status:accepted,<br/>services_affected:N, tasks:[...]}]

    classDef ok fill:#dcfce7,stroke:#10b981
    classDef warn fill:#fef3c7,stroke:#f59e0b
    classDef err fill:#fecaca,stroke:#ef4444

    class R200_ACC ok
    class R200_IGN1,R200_IGN2,R200_IGN3,R200_IGN4,R200_DEF warn
    class R403,R400 err
```

**响应码策略：**
- 真正业务无关 / 配置错误 → **4xx**（GitLab 不重试这种）
- 业务可忽略（不归我管的事件）→ **200 ignored**（GitLab 也不重试）
- 真接受了任务 → **200 accepted**

**绝对不返回 5xx**（除非真的内部崩溃），因为 GitLab 默认对 5xx 会重试，会引发雪崩。

---

## 场景 8：扫描任务的状态机

```mermaid
stateDiagram-v2
    [*] --> QUEUED: submit() 入队
    QUEUED --> DEDUPED: 同 dedup_key 已存在
    QUEUED --> RUNNING: _run 拿到执行权
    QUEUED --> CANCELLED: asyncio.Task 在第一个 await 之前被 cancel<br/>(done_callback 兜底)
    RUNNING --> COMPLETED: scanner 正常返回
    RUNNING --> CANCELLED: 收到 CancelledError<br/>(超越触发)
    RUNNING --> FAILED: scanner 抛非 Cancel 异常
    DEDUPED --> [*]
    COMPLETED --> [*]
    CANCELLED --> [*]
    FAILED --> [*]
```

---

## 总览：一个 webhook 的完整数据流

```
HTTP POST /api/webhook
    │
    ├─ Headers: X-Gitlab-Token ─→ 403 if mismatch
    │
    ├─ Body: dict (raw JSON) ─→ 400 if not JSON
    │
    ▼
parse_gitlab_webhook(payload)
    │
    ├─ object_kind != push/MR ─→ 200 ignored
    ├─ malformed required fields ─→ 200 ignored
    ├─ MR action 不是 scannable ─→ 200 ignored
    │
    ▼
ChangeEvent { repo_url, ref, sha, changed_files, ... }
    │
    ▼
map_to_services(event, manifest)
    │
    ├─ changed_files=None (MR) ─→ 200 deferred
    ├─ repo 不在 manifest ─→ 200 ignored
    ├─ 文件全在根目录 ─→ 200 ignored (空 list)
    │
    ▼
list[ServiceChange] { service, scoped_files, event }
    │
    ▼
for sc in list:
    coordinator.submit(sc)
        │
        ├─ dedup_key 已见 ─→ ScanTask(DEDUPED)
        ├─ supersession_key 已活跃 ─→ 取消旧 + 起新
        ├─ main 分支 ─→ 直接起，绝不取消
        │
        ▼
    ScanTask(QUEUED) → asyncio.create_task(scanner(sc))
    │
    ▼
200 accepted { services_affected, tasks: [...] }

  ────────── 异步后台 ──────────
  scanner(sc):
    Phase 1: 只打 log (MOCK SCAN)
    Phase 2+: 拉源码 → Semgrep → CodeQL → AI 后处理 → 报告
  
  task.status: QUEUED → RUNNING → COMPLETED/CANCELLED/FAILED
```
