"""Inspect untrusted plain text before admitting it to an agent's context."""

from .gate import Inspection, Policy, inspect_content

__all__ = ["Inspection", "Policy", "inspect_content"]
