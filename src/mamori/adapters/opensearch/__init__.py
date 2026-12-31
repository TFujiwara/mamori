"""Adaptador de OpenSearch — consultas tipadas a índices de logs (nivel 0:
solo lectura; la escritura al índice no existe)."""

from mamori.adapters.opensearch.client import (
    OpenSearchBadResponseError,
    OpenSearchConfig,
    OpenSearchError,
    OpenSearchHttpError,
    OpenSearchRequestError,
    OpenSearchResponseError,
    OpenSearchTransportError,
    OpenSearchWriteDeniedError,
    auth_header,
    normalize_base,
    read,
    search,
)

__all__ = [
    "OpenSearchBadResponseError",
    "OpenSearchConfig",
    "OpenSearchError",
    "OpenSearchHttpError",
    "OpenSearchRequestError",
    "OpenSearchResponseError",
    "OpenSearchTransportError",
    "OpenSearchWriteDeniedError",
    "auth_header",
    "normalize_base",
    "read",
    "search",
]
