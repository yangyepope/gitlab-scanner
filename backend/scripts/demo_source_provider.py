"""Demo: SourceProvider 实际跑起来什么样子.

这个脚本不真连 GitLab，用 httpx.MockTransport 模拟出 archive endpoint。
看完一遍能直观知道：
  - 一次 fetch 在缓存目录里造了什么
  - 同 sha 的第二次 fetch 走缓存（不重发 HTTP）
  - 同 sha 的并发 fetch 被 dedup
  - 取消时 .tmp 是否清干净
  - 不同 sha 的 fetch 共享同 repo 的目录前缀

用法：
  cd backend
  python -m scripts.demo_source_provider
"""
import asyncio
import io
import shutil
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import httpx

import app.services.source as src_module
from app.services.source import SourceProvider


# ── 构造假的 GitLab tar.gz ─────────────────────────────────────────


def make_repo_tarball(top: str, files: dict[str, bytes]) -> bytes:
    """GitLab archive 一般长这样：解压后所有文件在 <project>-<sha>/ 下。"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, content in files.items():
            info = tarfile.TarInfo(name=f"{top}/{path}")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


# ── 漂亮的 print ──────────────────────────────────────────────────


def banner(text: str) -> None:
    print(f"\n{'═' * 72}\n  {text}\n{'═' * 72}")


def show_tree(path: Path, indent: str = "", max_depth: int = 4, depth: int = 0) -> None:
    if depth > max_depth:
        return
    entries = sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name))
    for entry in entries:
        marker = "📁" if entry.is_dir() else "📄"
        size = ""
        if entry.is_file():
            size = f"  ({entry.stat().st_size} B)"
        print(f"{indent}{marker} {entry.name}{size}")
        if entry.is_dir():
            show_tree(entry, indent + "   ", max_depth, depth + 1)


# ── 演示主流程 ────────────────────────────────────────────────────


async def main() -> int:
    cache_dir = Path(tempfile.mkdtemp(prefix="source-demo-"))
    print(f"缓存目录（临时）: {cache_dir}")

    # 准备两个不同 sha 的"仓库内容"
    tar_v1 = make_repo_tarball(
        "sts-aaa1234",
        {
            "README.md": b"# sts service\n",
            "pom.xml": b"<project/>\n",
            "src/main/java/Login.java": b"public class Login { }\n",
            "src/main/java/User.java": b"public class User { }\n",
        },
    )
    tar_v2 = make_repo_tarball(
        "sts-bbb5678",
        {
            "README.md": b"# sts service (v2)\n",
            "pom.xml": b"<project/>\n",
            "src/main/java/Login.java": b"public class Login { v2 }\n",
        },
    )

    # MockTransport 路由：根据 ?sha= 返回不同的 tarball
    call_log: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sha = request.url.params.get("sha", "")
        token = request.headers.get("PRIVATE-TOKEN", "<missing>")
        call_log.append(f"GET archive sha={sha[:8]} token={token[:10]}...")
        if sha == "aaa1234":
            return httpx.Response(200, content=tar_v1)
        if sha == "bbb5678":
            return httpx.Response(200, content=tar_v2)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)

    # 把 SourceProvider 内部的 httpx.AsyncClient 替换成挂了 transport 的版本
    real_client_cls = httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client_cls(*args, **kwargs)

    src_module.httpx.AsyncClient = fake_client  # type: ignore[assignment]

    try:
        sp = SourceProvider(
            cache_dir=cache_dir,
            gitlab_url="https://gitlab.example.test",
            access_token="glpat-FAKE-TOKEN-123",
            max_concurrent=3,
            pull_timeout=30,
            max_repo_size_mb=100,
            disk_free_min_pct=0.0,
        )

        # ── 场景 1: 首次拉取 sha=aaa1234 ───────────────────────────
        banner("场景 1：首次拉取 sts.git @ aaa1234")
        t0 = time.time()
        path1 = await sp.fetch_repo(
            repo_url="https://gitlab.example.test/grp/sts.git",
            sha="aaa1234",
            project_id=15,
        )
        print(f"耗时: {(time.time() - t0) * 1000:.1f} ms")
        print(f"返回路径: {path1}")
        print(f"HTTP 调用次数: {len(call_log)}")
        print("\n📂 缓存目录树：")
        show_tree(cache_dir)
        print("\n📄 拉到的 README.md 内容：")
        print((path1 / "README.md").read_text())

        # ── 场景 2: 同 sha 再拉 → 命中缓存，不发 HTTP ────────────
        banner("场景 2：再次拉取 sts.git @ aaa1234（应命中缓存）")
        prior_calls = len(call_log)
        t0 = time.time()
        path1b = await sp.fetch_repo(
            repo_url="https://gitlab.example.test/grp/sts.git",
            sha="aaa1234",
            project_id=15,
        )
        print(f"耗时: {(time.time() - t0) * 1000:.1f} ms")
        print(f"新增 HTTP 调用: {len(call_log) - prior_calls}（应为 0）")
        print(f"返回路径与第一次相同: {path1b == path1}")

        # ── 场景 3: 拉新 sha → 触发新一次 HTTP ────────────────────
        banner("场景 3：拉 sts.git @ bbb5678（新 SHA，应触发 HTTP）")
        prior_calls = len(call_log)
        t0 = time.time()
        path2 = await sp.fetch_repo(
            repo_url="https://gitlab.example.test/grp/sts.git",
            sha="bbb5678",
            project_id=15,
        )
        print(f"耗时: {(time.time() - t0) * 1000:.1f} ms")
        print(f"新增 HTTP 调用: {len(call_log) - prior_calls}")
        print(f"\n📂 缓存目录树（aaa1234 和 bbb5678 共存）：")
        show_tree(cache_dir)

        # ── 场景 4: 3 个并发拉同 sha → 只发一次 HTTP ─────────────
        banner("场景 4：3 个 goroutine 同时拉 ccc9999（dedup 验证）")

        # 准备 ccc 的 tarball
        tar_v3 = make_repo_tarball("sts-ccc9999", {"a.txt": b"ok"})

        # 让 handler 慢一点，确保 3 个都能并发到锁
        async def slow_handler(request: httpx.Request) -> httpx.Response:
            sha = request.url.params.get("sha", "")
            if sha == "ccc9999":
                call_log.append(f"GET archive sha={sha[:8]} (slow handler)")
                await asyncio.sleep(0.3)
                return httpx.Response(200, content=tar_v3)
            return handler(request)

        # 临时换 transport
        new_transport = httpx.MockTransport(slow_handler)
        def new_fake(*args, **kwargs):
            kwargs["transport"] = new_transport
            return real_client_cls(*args, **kwargs)
        src_module.httpx.AsyncClient = new_fake  # type: ignore[assignment]

        prior_calls = len(call_log)
        t0 = time.time()
        tasks = [
            asyncio.create_task(sp.fetch_repo(
                repo_url="https://gitlab.example.test/grp/sts.git",
                sha="ccc9999",
                project_id=15,
            ))
            for _ in range(3)
        ]
        results = await asyncio.gather(*tasks)
        elapsed = (time.time() - t0) * 1000

        print(f"3 个并发拉取总耗时: {elapsed:.1f} ms（不是 3×300ms，证明 dedup 生效）")
        print(f"新增 HTTP 调用: {len(call_log) - prior_calls}（应为 1）")
        print(f"3 个返回路径完全一致: {all(p == results[0] for p in results)}")

        # ── 场景 5: 拉取期间取消 → tmp 清干净 ─────────────────────
        banner("场景 5：拉到一半取消（应清理 .tmp）")

        block = asyncio.Event()

        async def blocking_handler(request: httpx.Request) -> httpx.Response:
            await block.wait()
            return httpx.Response(200, content=tar_v3)

        block_transport = httpx.MockTransport(blocking_handler)
        def block_fake(*args, **kwargs):
            kwargs["transport"] = block_transport
            return real_client_cls(*args, **kwargs)
        src_module.httpx.AsyncClient = block_fake  # type: ignore[assignment]

        cancel_task = asyncio.create_task(sp.fetch_repo(
            repo_url="https://gitlab.example.test/grp/sts.git",
            sha="ddd0000",
            project_id=15,
        ))
        await asyncio.sleep(0.1)  # 等任务进入下载阶段
        cancel_task.cancel()
        try:
            await cancel_task
        except asyncio.CancelledError:
            print("任务正确抛出 CancelledError ✓")

        # 检查 tmp 残留
        repos_dir = cache_dir / "repos"
        tmp_files = [p for p in repos_dir.rglob("*") if ".tmp" in p.name]
        ddd_dir = list(repos_dir.rglob("ddd0000"))
        print(f"残留 .tmp 文件: {tmp_files}（应为空）")
        print(f"ddd0000 缓存目录: {ddd_dir}（应为空，没有完整缓存）")

        # ── 场景 6: 命中缓存场景下，验证 service path 解析 ────────
        banner("场景 6：fetch_service 按 path_in_repo 返回子目录")

        # 准备一个 monorepo 风格的 tarball
        mono_tar = make_repo_tarball(
            "mono-xxx7777",
            {
                "services/a/A.java": b"// service a\n",
                "services/b/B.java": b"// service b\n",
                "README.md": b"root\n",
            },
        )

        def mono_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=mono_tar)

        mono_transport = httpx.MockTransport(mono_handler)
        def mono_fake(*args, **kwargs):
            kwargs["transport"] = mono_transport
            return real_client_cls(*args, **kwargs)
        src_module.httpx.AsyncClient = mono_fake  # type: ignore[assignment]

        from app.models import ChangeEvent, Service, ServiceChange

        sc_a = ServiceChange(
            service=Service(
                name="svc-a",
                repo_url="https://gitlab.example.test/grp/mono.git",
                path_in_repo="services/a",
            ),
            scoped_files=["services/a/A.java"],
            event=ChangeEvent(
                event_type="push",
                project_id=20,
                repo_url="https://gitlab.example.test/grp/mono.git",
                ref="main",
                after_sha="xxx7777",
                changed_files=["services/a/A.java"],
                actor="demo",
            ),
        )
        path_a = await sp.fetch_service(sc_a)
        print(f"返回路径: {path_a}")
        print(f"路径末段（应为 'a'）: {path_a.name}")
        print(f"A.java 内容: {(path_a / 'A.java').read_text().strip()}")

        # 同 sha 不同服务，共享缓存
        sc_b = ServiceChange(
            service=Service(
                name="svc-b",
                repo_url="https://gitlab.example.test/grp/mono.git",
                path_in_repo="services/b",
            ),
            scoped_files=["services/b/B.java"],
            event=sc_a.event,
        )
        prior_calls = len(call_log)
        path_b = await sp.fetch_service(sc_b)
        print(f"\nsvc-b 也拉了，新增 HTTP 调用: {len(call_log) - prior_calls}（应为 0，命中缓存）")
        print(f"svc-b 返回路径: {path_b}")

        # ── 总览 ──────────────────────────────────────────────────
        banner("总览：调用日志")
        for i, line in enumerate(call_log, 1):
            print(f"  {i}. {line}")

        print(f"\n📊 全部完成。HTTP 总调用次数: {len(call_log)}")
        print(f"📂 最终缓存目录大小：")
        total_bytes = sum(p.stat().st_size for p in cache_dir.rglob("*") if p.is_file())
        print(f"  {total_bytes:,} bytes ({total_bytes / 1024:.1f} KB)")

        return 0

    finally:
        src_module.httpx.AsyncClient = real_client_cls  # type: ignore[assignment]
        shutil.rmtree(cache_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
