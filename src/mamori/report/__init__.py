"""Informes Markdown con evidencias enlazadas al grafo del caso."""

from mamori.report.generator import ReportGenerator
from mamori.report.mitre import TECHNIQUE_MAP, map_mitre

__all__ = ["TECHNIQUE_MAP", "ReportGenerator", "map_mitre"]
