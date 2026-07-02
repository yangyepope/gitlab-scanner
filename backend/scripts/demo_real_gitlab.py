"""真实拉取演示：连 http://code.paraview.cn/aigs/middleground 的真实 GitLab。

使用方式：
  cd backend
  export GITLAB_ACCESS_TOKEN=glpat-xxxxxxxxxxxxxx
  python -m scripts.demo_real_gitlab

可选环境变量：
  GITLAB_URL          默认 http://code.paraview.cn
  SERVICE_NAME        默认 sts （aigs/middleground/<name>）
  BRANCH              默认 main
  CACHE_DIR           默认 /tmp/source-real-demo
"""
import asyncio
import os
import shutil
import sys
import time
from pathlib import Path

import httpx

from app.services.source import (
    AuthenticationError,
    NotFoundError,
    SourceProvider,
)


GITLAB_URL = os.environ.get("GITLAB_URL", "http://code.paraview.cn").rstrip("/")
TOKEN = os.environ.get("GITLAB_ACCESS_TOKEN")
NAMESPACE = "aigs/middleground"
SERVICE_NAME = os.environ.get("SERVICE_NAME", "sts")
BRANCH = os.environ.get("BRANCH", "main")
CACHE_DIR = Path(os.environ.get("CACHE_DIR", "/tmp/source-real-demo"))


def banner(text: str) -> None:
    print(f"\n{'═' * 72}\n  {text}\n{'═' * 72}")


def fail(msg: str) -> int:
    print(f"❌ {msg}", file=sys.stderr)
    return 1


async def find_project_id(client: httpx.AsyncClient) -> int | None:
    """通过 GitLab API 查找 aigs/middleground/<SERVICE_NAME> 的 project_id。"""
    encoded = f"{NAMESPACE.replace('/', '%2F')}%2F{SERVICE_NAME}"
    url = f"{GITLAB_URL}/api/v4/projects/{encoded}"
    r = await client.get(url, headers={"PRIVATE-TOKEN": TOKEN})
    if r.status_code == 401:
        print("❌ Token 无效 (401)。检查 GITLAB_ACCESS_TOKEN")
        return None
    if r.status_code == 403:
        print("❌ Token 权限不足 (403)。需要 read_api + read_repository scope")
        return None
    if r.status_code == 404:
        print(f"❌ project 找不到: {NAMESPACE}/{SERVICE_NAME}")
        return None
    r.raise_for_status()
    data = r.json()
    print(f"✓ 找到 project: id={data['id']}  name={data['name']}  default_branch={data.get('default_branch')}")
    return data["id"]


async def find_latest_sha(client: httpx.AsyncClient, project_id: int) -> str | None:
    """取指定分支 HEAD 的 SHA。"""
    url = f"{GITLAB_URL}/api/v4/projects/{project_id}/repository/branches/{BRANCH}"
    r = await client.get(url, headers={"PRIVATE-TOKEN": TOKEN})
    if r.status_code == 404:
        print(f"❌ 分支不存在: {BRANCH}")
        return None
    r.raise_for_status()
    data = r.json()
    sha = data["commit"]["id"]
    print(f"✓ 分支 {BRANCH} HEAD = {sha[:12]}")
    print(f"  作者：{data['commit']['author_name']}")
    print(f"  时间：{data['commit']['committed_date']}")
    print(f"  消息：{data['commit']['title']}")
    return sha


async def main() -> int:
    if not TOKEN:
        return fail(
            "请先 export GITLAB_ACCESS_TOKEN=glpat-xxxx\n"
            "  Group Access Token: aigs/middleground → Settings → Access Tokens\n"
            "  Role: Reporter, Scope: read_api + read_repository"
        )

    print(f"GitLab URL:    {GITLAB_URL}")
    print(f"Namespace:     {NAMESPACE}")
    print(f"Service:       {SERVICE_NAME}")
    print(f"Branch:        {BRANCH}")
    print(f"Cache dir:     {CACHE_DIR}")
    print(f"Token:         {TOKEN[:10]}...{TOKEN[-4:] if len(TOKEN) > 14 else ''}")

    # 1. 查 project id + 最新 sha
    banner("步骤 1：用 GitLab API 查 project_id + HEAD sha")
    async with httpx.AsyncClient(timeout=30) as client:
        project_id = await find_project_id(client)
        if project_id is None:
            return 1
        sha = await find_latest_sha(client, project_id)
        if sha is None:
            return 1

    repo_url = f"{GITLAB_URL}/{NAMESPACE}/{SERVICE_NAME}.git"

    # 2. 用 SourceProvider 真的拉一次
    banner("步骤 2：第一次拉取（应该真发 HTTP）")
    sp = SourceProvider(
        cache_dir=CACHE_DIR,
        gitlab_url=GITLAB_URL,
        access_token=TOKEN,
        max_concurrent=2,
        pull_timeout=300,
        max_repo_size_mb=2000,
        disk_free_min_pct=1.0,
    )

    try:
        t0 = time.time()
        path1 = await sp.fetch_repo(
            repo_url=repo_url, sha=sha, project_id=project_id
        )
        elapsed = time.time() - t0

        # 统计
        files = list(path1.rglob("*"))
        file_count = sum(1 for f in files if f.is_file())
        dir_count = sum(1 for f in files if f.is_dir())
        total_bytes = sum(f.stat().st_size for f in files if f.is_file())

        print(f"✓ 耗时：{elapsed:.2f} 秒")
        print(f"✓ 返回路径：{path1}")
        print(f"✓ 文件数：{file_count}（目录 {dir_count}）")
        print(f"✓ 总大小：{total_bytes:,} bytes ({total_bytes / 1024 / 1024:.2f} MB)")

        # 检测语言（很粗略，看常见构建文件）
        print(f"\n📂 顶层目录内容：")
        for p in sorted(path1.iterdir())[:20]:
            marker = "📁" if p.is_dir() else "📄"
            size = f" ({p.stat().st_size} B)" if p.is_file() else ""
            print(f"  {marker} {p.name}{size}")

        # 简单语言探测
        signals = {
            "pom.xml": "Java + Maven",
            "build.gradle": "Java + Gradle",
            "package.json": "Node.js",
            "go.mod": "Go",
            "requirements.txt": "Python",
            "Cargo.toml": "Rust",
            "Dockerfile": "Docker",
        }
        detected = [name for name in signals if (path1 / name).exists()]
        if detected:
            print(f"\n🔍 探测到：{', '.join(signals[n] for n in detected)}")
    except AuthenticationError as exc:
        return fail(f"认证失败: {exc}")
    except NotFoundError as exc:
        return fail(f"未找到: {exc}")
    except Exception as exc:
        return fail(f"拉取失败: {type(exc).__name__}: {exc}")

    # 3. 第二次拉同 SHA → 命中缓存
    banner("步骤 3：第二次拉同 SHA（应秒返回，命中缓存）")
    t0 = time.time()
    path2 = await sp.fetch_repo(repo_url=repo_url, sha=sha, project_id=project_id)
    elapsed = time.time() - t0
    print(f"✓ 耗时：{(elapsed * 1000):.1f} ms")
    print(f"✓ 路径一致：{path1 == path2}")

    # 4. 列出 sts 服务的接口提取候选（启发式找 @RequestMapping 等）
    banner("步骤 4：粗略检测代码内容（找 Controller / @RequestMapping）")
    controllers = list(path1.rglob("*Controller.java"))
    if controllers:
        print(f"✓ 找到 {len(controllers)} 个 Java Controller 文件：")
        for c in controllers[:10]:
            print(f"  📄 {c.relative_to(path1)}")
        if len(controllers) > 10:
            print(f"  ... 还有 {len(controllers) - 10} 个")
    else:
        print("（没找到 *Controller.java）")

    # 5. 缓存目录最终样子
    banner("步骤 5：最终缓存目录大小")
    cache_files = list(CACHE_DIR.rglob("*"))
    cache_bytes = sum(f.stat().st_size for f in cache_files if f.is_file())
    print(f"✓ {CACHE_DIR}: {cache_bytes:,} bytes ({cache_bytes / 1024 / 1024:.2f} MB)")
    print(f"  文件数：{sum(1 for f in cache_files if f.is_file())}")

    print(f"\n🎉 完成。要清理缓存运行：rm -rf {CACHE_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
