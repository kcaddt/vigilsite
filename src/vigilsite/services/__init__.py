"""Domain service layer for the VigilSite authenticated portal and admin console.

Exports the four workspace-scoped and founder-admin services built over the
``TenantRepository`` and ``CatalogRepository`` protocols.
"""

from vigilsite.services.admin_service import (
    AdminOverview,
    AdminService,
    AdminWorkspaceSummary,
)
from vigilsite.services.csv_import_service import (
    ALLOWED_EXTENSIONS,
    MAX_CSV_BYTES,
    MAX_CSV_ROWS,
    MAX_DIAGNOSTIC_CSV_BYTES,
    MAX_DIAGNOSTIC_CSV_ROWS,
    CsvImportService,
)
from vigilsite.services.digest_service import (
    DigestPreview,
    DigestService,
    DigestSettingsView,
)
from vigilsite.services.portfolio_service import (
    CatalogSearchHit,
    CatalogSearchResult,
    PortfolioKpis,
    PortfolioService,
    PortfolioView,
    SwapStatus,
    sanitize_csv_cell,
)

__all__ = [
    "ALLOWED_EXTENSIONS",
    "AdminOverview",
    "AdminService",
    "AdminWorkspaceSummary",
    "CatalogSearchHit",
    "CatalogSearchResult",
    "CsvImportService",
    "DigestPreview",
    "DigestService",
    "DigestSettingsView",
    "MAX_CSV_BYTES",
    "MAX_CSV_ROWS",
    "MAX_DIAGNOSTIC_CSV_BYTES",
    "MAX_DIAGNOSTIC_CSV_ROWS",
    "PortfolioKpis",
    "PortfolioService",
    "PortfolioView",
    "SwapStatus",
    "sanitize_csv_cell",
]
