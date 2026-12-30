"""Adaptadores de acción (nivel 2): interfaz y referencia dry-run."""

from mamori.adapters.action.base import ActionAdapter
from mamori.adapters.action.dryrun import DryRunActionAdapter, build_dry_run_registry

__all__ = ["ActionAdapter", "DryRunActionAdapter", "build_dry_run_registry"]
