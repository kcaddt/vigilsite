"""Pre-indexed SQLite FTS5 ICPE catalog builder package."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from vigilsite.catalog.builder import (
        CATALOG_SCHEMA_VERSION,
        build_catalog_from_json,
        build_site_ai_summary,
    )

__all__ = [
    "CATALOG_SCHEMA_VERSION",
    "build_catalog_from_json",
    "build_site_ai_summary",
]


def __getattr__(name: str) -> Any:
    """Lazily expose builder symbols so ``python -m vigilsite.catalog.builder`` emits no warning."""
    if name in __all__:
        from vigilsite.catalog import builder

        return getattr(builder, name)
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
