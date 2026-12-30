"""Adaptador de Velociraptor (nivel 0: solo lectura)."""

from mamori.adapters.velociraptor.client import VelociraptorAdapter, assert_readonly_vql

__all__ = ["VelociraptorAdapter", "assert_readonly_vql"]
