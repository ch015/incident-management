"""Case reports (v0.3): one dict built from the event log, rendered as Markdown, HTML or JSON."""

from .build import build_report, to_html, to_json, to_markdown

__all__ = ["build_report", "to_html", "to_json", "to_markdown"]
