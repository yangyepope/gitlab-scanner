"""Tests for OutboundCallExtractor — Feign + RestTemplate + WebClient call sites."""
from __future__ import annotations

from pathlib import Path
from textwrap import dedent

from app.services.extractors.base import (
    ExtractedFeignInterface,
    ExtractedFeignMethod,
)
from app.services.extractors.outbound import OutboundCallExtractor


def write_java(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(dedent(content).lstrip(), encoding="utf-8")
    return p


def _tenant_feign() -> ExtractedFeignInterface:
    return ExtractedFeignInterface(
        interface_fqn="com.x.client.TenantClient",
        target_service="tap",
        methods=[
            ExtractedFeignMethod(
                http_method="GET",
                path="/tenant/enable/list",
                handler_method="listEnableTenant",
                line_number=1,
            ),
        ],
    )


# ── Feign invocations ────────────────────────────────────────────────


def test_feign_call_site_by_variable(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            public void go() {
                tenantClient.listEnableTenant();
            }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [_tenant_feign()])
    assert len(calls) == 1
    c = calls[0]
    assert c.kind == "feign"
    assert c.target_host == "tap"
    assert c.target_path == "/tenant/enable/list"
    assert c.http_method == "GET"
    assert c.confidence == "high"
    assert c.caller_method == "go"


def test_feign_call_site_by_classname(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() { TenantClient.listEnableTenant(); }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [_tenant_feign()])
    assert len(calls) == 1
    assert calls[0].target_host == "tap"


def test_feign_method_not_called_yields_nothing(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc { void go() { something.else(); } }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [_tenant_feign()])
    assert calls == []


# ── RestTemplate ─────────────────────────────────────────────────────


def test_resttemplate_literal_url(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() {
                restTemplate.getForObject("http://authz-svc/api/check", String.class);
            }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert len(calls) == 1
    c = calls[0]
    assert c.kind == "resttemplate"
    assert c.target_host == "authz-svc"
    assert c.target_path == "/api/check"
    assert c.http_method == "GET"
    assert c.resolution == "literal"


def test_resttemplate_variable_base_url(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() {
                restTemplate.postForEntity("${service.url.tap}/tenant/save", body, Void.class);
            }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert len(calls) == 1
    c = calls[0]
    assert c.target_host is None
    assert c.target_path == "/tenant/save"
    assert c.http_method == "POST"
    assert c.resolution == "variable"


def test_resttemplate_exchange_reads_httpmethod(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() {
                restTemplate.exchange("http://svc/x", HttpMethod.DELETE, entity, Void.class);
            }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert len(calls) == 1
    assert calls[0].http_method == "DELETE"
    assert calls[0].target_host == "svc"


def test_ambiguous_put_on_map_is_ignored(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() {
                map.put("key", value);
                cache.delete("k");
            }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert calls == []


def test_ambiguous_put_on_resttemplate_is_kept(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() { restTemplate.put("http://svc/x/1", body); }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert len(calls) == 1
    assert calls[0].http_method == "PUT"


def test_resttemplate_variable_url_arg_is_unresolved(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() { restTemplate.getForObject(url, String.class); }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert len(calls) == 1
    c = calls[0]
    assert c.resolution == "unresolved"
    assert c.target_host is None and c.target_path is None
    assert c.http_method == "GET"


# ── WebClient ────────────────────────────────────────────────────────


def test_webclient_fluent_uri(tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/Svc.java", """
        public class Svc {
            void go() {
                webClient.get().uri("/users/1").retrieve();
            }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert len(calls) == 1
    c = calls[0]
    assert c.kind == "webclient"
    assert c.http_method == "GET"
    assert c.target_path == "/users/1"


# ── hygiene ──────────────────────────────────────────────────────────


def test_test_files_are_skipped(tmp_path: Path) -> None:
    write_java(tmp_path, "src/test/java/SvcTest.java", """
        public class SvcTest {
            void t() { restTemplate.getForObject("http://svc/x", String.class); }
        }
    """)
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert calls == []


def test_non_java_root_yields_nothing(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("requests.get('http://svc/x')\n", encoding="utf-8")
    calls = OutboundCallExtractor().extract(tmp_path, [])
    assert calls == []
