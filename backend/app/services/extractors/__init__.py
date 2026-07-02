"""Interface extractors per language/framework.

Two flavors:
  - Inbound  — server-side endpoint declarations (e.g. @RestController)
               → SpringExtractor → list[ExtractedInterface]
  - Outbound — client-side API contracts (e.g. @FeignClient)
               → FeignExtractor → list[ExtractedFeignInterface]

Both share `_description` for Javadoc / @Operation parsing and the
constant-map mechanism for resolving `OidcEndpoints.AUTHORIZE`-style
qualified references.

DB persistence: `writer.upsert_interfaces()` and
`writer.upsert_feign_interfaces()` turn extractor output into DB rows
idempotently. AI-enriched columns are preserved across re-extractions.

Future:
  - FastApiExtractor (Python)
  - ExpressExtractor (Node/JS)
  - GinExtractor (Go)
  - ProtoExtractor (gRPC .proto files)
"""
from .base import (
    ExtractedFeignInterface,
    ExtractedFeignMethod,
    ExtractedInterface,
    Extractor,
)
from .feign import FeignExtractor
from .go import GinExtractor
from .javascript import ExpressExtractor, NestJsExtractor
from .python import FastApiExtractor, FlaskExtractor
from .spring import SpringExtractor
from .writer import (
    FeignWriteReport,
    InterfaceWriteReport,
    upsert_feign_interfaces,
    upsert_interfaces,
)

__all__ = [
    "ExpressExtractor",
    "ExtractedInterface",
    "ExtractedFeignInterface",
    "ExtractedFeignMethod",
    "Extractor",
    "FastApiExtractor",
    "FeignExtractor",
    "FeignWriteReport",
    "FlaskExtractor",
    "GinExtractor",
    "InterfaceWriteReport",
    "NestJsExtractor",
    "SpringExtractor",
    "upsert_feign_interfaces",
    "upsert_interfaces",
]
