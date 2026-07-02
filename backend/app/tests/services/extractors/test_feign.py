"""Tests for FeignExtractor + shared description helper."""
from __future__ import annotations

from pathlib import Path
from textwrap import dedent

import pytest

from app.services.extractors._description import extract_description
from app.services.extractors.feign import FeignExtractor


def write_java(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(dedent(content).lstrip(), encoding="utf-8")
    return p


# ── description helper ──────────────────────────────────────────────


def test_description_from_javadoc() -> None:
    src = """
        /**
         * 查询用户列表
         */
        @GetMapping("/users")
        public void list() {}
    """.lstrip()
    anno_pos = src.index("@GetMapping")
    assert extract_description(src, anno_pos) == "查询用户列表"


def test_description_from_operation_summary_only() -> None:
    src = """
        @Operation(summary = "校验权限")
        @PostMapping("/check")
        public void check() {}
    """.lstrip()
    anno_pos = src.index("@PostMapping")
    assert extract_description(src, anno_pos) == "校验权限"


def test_description_from_operation_summary_and_description() -> None:
    src = """
        @Operation(summary = "校验权限", description = "通过 PEP 检查用户对资源的权限")
        @PostMapping("/check")
        public void check() {}
    """.lstrip()
    anno_pos = src.index("@PostMapping")
    assert extract_description(src, anno_pos) == "校验权限 — 通过 PEP 检查用户对资源的权限"


def test_description_operation_preferred_over_javadoc() -> None:
    src = """
        /**
         * 旧的 Javadoc 描述
         */
        @Operation(summary = "新的 Operation 描述")
        @GetMapping("/x")
        public void x() {}
    """.lstrip()
    anno_pos = src.index("@GetMapping")
    assert extract_description(src, anno_pos) == "新的 Operation 描述"


def test_description_javadoc_strips_tags() -> None:
    src = """
        /**
         * 创建用户
         * @param req 请求体
         * @return 用户信息
         */
        @PostMapping
        public void create() {}
    """.lstrip()
    anno_pos = src.index("@PostMapping")
    assert extract_description(src, anno_pos) == "创建用户"


def test_description_multiline_javadoc() -> None:
    src = """
        /**
         * 第一行描述
         * 第二行描述
         */
        @GetMapping
        public void m() {}
    """.lstrip()
    anno_pos = src.index("@GetMapping")
    assert extract_description(src, anno_pos) == "第一行描述 第二行描述"


def test_description_none_when_absent() -> None:
    src = """
        @GetMapping("/x")
        public void x() {}
    """.lstrip()
    anno_pos = src.index("@GetMapping")
    assert extract_description(src, anno_pos) is None


def test_description_does_not_leak_across_methods() -> None:
    """Javadoc above an EARLIER method must not be attributed to a LATER one."""
    src = """
        public class X {
            /** 第一个方法 */
            @GetMapping("/a")
            public void a() {}

            @GetMapping("/b")
            public void b() {}
        }
    """.lstrip()
    # Description for /b should be None — the javadoc above /a stops at `}`
    # of method a (and `;` of statements, but actually a() has no body
    # statements so the `}` is the stop boundary).
    b_pos = src.index("@GetMapping(\"/b\")")
    assert extract_description(src, b_pos) is None


# ── FeignExtractor ──────────────────────────────────────────────────


@pytest.fixture
def extractor() -> FeignExtractor:
    return FeignExtractor()


def test_basic_feign_client(extractor: FeignExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "tap-client/TenantClient.java", """
        package com.x.tap.client;

        import org.springframework.cloud.openfeign.FeignClient;
        import org.springframework.web.bind.annotation.GetMapping;

        /**
         * TAP 租户服务客户端
         */
        @FeignClient(value = "tap", url = "${service.url.tap:}")
        public interface TenantClient {

            /**
             * 查询所有启用的租户
             */
            @GetMapping("/tenant/enable/list")
            Response<List<TenantVo>> listEnableTenant();
        }
    """)

    [iface] = extractor.extract(tmp_path)

    assert iface.interface_fqn == "com.x.tap.client.TenantClient"
    assert iface.target_service == "tap"
    assert iface.base_url == "${service.url.tap:}"
    assert iface.resolution == "variable"
    assert iface.description == "TAP 租户服务客户端"
    assert len(iface.methods) == 1
    method = iface.methods[0]
    assert method.http_method == "GET"
    assert method.path == "/tenant/enable/list"
    assert method.handler_method == "listEnableTenant"
    assert method.description == "查询所有启用的租户"


def test_literal_url_resolution(extractor: FeignExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @FeignClient(name = "tap", url = "http://placeholder")
        public interface X {
            @GetMapping("/x") String x();
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.resolution == "literal"
    assert iface.base_url == "http://placeholder"
    assert iface.target_service == "tap"


def test_value_preferred_over_name(extractor: FeignExtractor, tmp_path: Path) -> None:
    """When both are present, value wins (matches Spring Cloud aliasing)."""
    write_java(tmp_path, "X.java", """
        package x;
        @FeignClient(value = "v-svc", name = "n-svc", url = "x")
        public interface X {
            @GetMapping("/x") String x();
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.target_service == "v-svc"


def test_no_url_arg_is_unresolved(extractor: FeignExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @FeignClient(value = "tap")
        public interface X {
            @GetMapping("/x") String x();
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.resolution == "unresolved"
    assert iface.base_url is None


def test_multiple_methods(extractor: FeignExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @FeignClient(value = "tap", url = "${service.url.tap:}")
        public interface X {
            @GetMapping("/a") String a();
            @PostMapping("/b") String b();
            @DeleteMapping("/c") String c();
        }
    """)

    [iface] = extractor.extract(tmp_path)
    methods = sorted(iface.methods, key=lambda m: m.path)
    assert [m.http_method for m in methods] == ["GET", "POST", "DELETE"]
    assert [m.path for m in methods] == ["/a", "/b", "/c"]


def test_class_level_request_mapping_prefix(
    extractor: FeignExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @FeignClient(value = "tap", url = "x")
        @RequestMapping("/api")
        public interface X {
            @GetMapping("/users") String list();
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.methods[0].path == "/api/users"


def test_constant_resolution_in_feign(
    extractor: FeignExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "Endpoints.java", """
        package x;
        public final class Endpoints {
            public static final String TENANT_LIST = "/tenant/list";
        }
    """)
    write_java(tmp_path, "TenantClient.java", """
        package x;
        @FeignClient(value = "tap", url = "x")
        public interface TenantClient {
            @GetMapping(Endpoints.TENANT_LIST) String list();
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.methods[0].path == "/tenant/list"


def test_non_feign_interface_ignored(
    extractor: FeignExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "Plain.java", """
        package x;
        public interface Plain {
            @GetMapping("/x") String x();
        }
    """)

    assert extractor.extract(tmp_path) == []


def test_controller_class_ignored(
    extractor: FeignExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "C.java", """
        package x;
        @RestController
        public class C {
            @GetMapping("/x") public String x() { return ""; }
        }
    """)

    assert extractor.extract(tmp_path) == []


def test_operation_summary_on_feign_method(
    extractor: FeignExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @FeignClient(value = "tap", url = "x")
        public interface X {
            @Operation(summary = "查询租户")
            @GetMapping("/x") String x();
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.methods[0].description == "查询租户"


def test_two_feign_clients_in_same_dir(
    extractor: FeignExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "ClientA.java", """
        package x;
        @FeignClient(value = "a", url = "${url.a:}")
        public interface ClientA {
            @GetMapping("/a") String a();
        }
    """)
    write_java(tmp_path, "ClientB.java", """
        package x;
        @FeignClient(value = "b", url = "${url.b:}")
        public interface ClientB {
            @PostMapping("/b") String b();
        }
    """)

    results = sorted(extractor.extract(tmp_path), key=lambda x: x.interface_fqn)
    assert [i.target_service for i in results] == ["a", "b"]
    assert [i.methods[0].http_method for i in results] == ["GET", "POST"]


def test_test_dir_ignored(extractor: FeignExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "src/test/java/X.java", """
        package x;
        @FeignClient(value = "skip", url = "x")
        public interface X {
            @GetMapping("/x") String x();
        }
    """)
    write_java(tmp_path, "src/main/java/Y.java", """
        package x;
        @FeignClient(value = "keep", url = "x")
        public interface Y {
            @GetMapping("/y") String y();
        }
    """)

    results = extractor.extract(tmp_path)
    assert [i.target_service for i in results] == ["keep"]
