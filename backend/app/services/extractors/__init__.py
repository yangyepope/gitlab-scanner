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
    ExtractedOutboundCall,
    Extractor,
)
from .feign import FeignExtractor
from .go import GinExtractor
from .javascript import ExpressExtractor, NestJsExtractor
from .outbound import OutboundCallExtractor
from .python import FastApiExtractor, FlaskExtractor
from .spring import SpringExtractor
from .writer import (
    FeignWriteReport,
    InterfaceWriteReport,
    OutboundWriteReport,
    upsert_feign_interfaces,
    upsert_interfaces,
    upsert_outbound_calls,
)

__all__ = [
    "ExpressExtractor",
    "ExtractedInterface",
    "ExtractedFeignInterface",
    "ExtractedFeignMethod",
    "ExtractedOutboundCall",
    "Extractor",
    "FastApiExtractor",
    "FeignExtractor",
    "FeignWriteReport",
    "FlaskExtractor",
    "GinExtractor",
    "InterfaceWriteReport",
    "NestJsExtractor",
    "OutboundCallExtractor",
    "OutboundWriteReport",
    "SpringExtractor",
    "upsert_feign_interfaces",
    "upsert_interfaces",
    "upsert_outbound_calls",
]
