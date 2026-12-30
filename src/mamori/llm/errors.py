"""Errores del nivel LLM."""

from __future__ import annotations


class NetworkError(Exception):
    """Fallo de red o respuesta no esperada de un backend LLM."""
