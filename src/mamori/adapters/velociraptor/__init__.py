"""Adaptador de Velociraptor (nivel 0: solo lectura)."""

from mamori.adapters.velociraptor.client import (
    VelociraptorAdapter,
    VelociraptorBadResponseError,
    VelociraptorError,
    VelociraptorTransportError,
    assert_readonly_vql,
)

__all__ = [
    "VelociraptorAdapter",
    "VelociraptorBadResponseError",
    "VelociraptorError",
    "VelociraptorTransportError",
    "assert_readonly_vql",
]