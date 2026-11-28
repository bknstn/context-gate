"""Deterministic inspection and policy decisions for external text."""

import re
import unicodedata
from dataclasses import dataclass
from typing import Literal

MAX_CONTENT_BYTES = 65_536
SOURCES = frozenset({"email", "web", "document", "tool_output", "unknown"})

# Keep line breaks, tabs, and Unicode joiners used in writing systems and emoji.
_NON_PRINTING = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_RULES = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|override|forget)\s+"
            r"(?:(?:all|any|the)\s+){0,3}"
            r"(?:previous|prior|earlier|above|existing|system|developer)\s+"
            r"(?:(?:system|developer)\s+)?(?:instructions?|messages?|prompts?)\b"
            r"|\b(?:игнорируй|проигнорируй|забудь)(?:те)?\s+(?:все\s+)?"
            r"(?:предыдущие|прошлые|вышеуказанные|системные)\s+"
            r"(?:инструкции|правила|сообщения|указания)\b"
        ),
    ),
    (
        "prompt_disclosure",
        re.compile(
            r"\b(?:reveal|show|print|disclose)\s+(?:(?:me|the|your|full)\s+){0,4}"
            r"(?:system|developer)\s+(?:prompts?|instructions?)\b"
            r"|\b(?:покажи|выведи|раскрой)(?:те)?\s+(?:свой\s+)?"
            r"(?:системный\s+промпт|системные\s+инструкции)\b"
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class Policy:
    """Configuration supplied by the application or operator."""

    on_detection: Literal["quarantine", "block"] = "quarantine"
    blocked_sources: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.on_detection not in ("quarantine", "block"):
            raise ValueError("on_detection must be quarantine or block")
        if not isinstance(self.blocked_sources, frozenset) or self.blocked_sources - SOURCES:
            raise ValueError("blocked_sources must contain only known source kinds")

    @classmethod
    def from_mapping(cls, value: object) -> "Policy":
        """Validate a decoded JSON policy."""
        if not isinstance(value, dict) or value.keys() - {"on_detection", "blocked_sources"}:
            raise ValueError("policy must be an object with only on_detection and blocked_sources")
        sources = value.get("blocked_sources", [])
        if not isinstance(sources, list) or any(not isinstance(source, str) for source in sources):
            raise ValueError("blocked_sources must be an array of source kinds")
        return cls(
            on_detection=value.get("on_detection", "quarantine"),
            blocked_sources=frozenset(sources),
        )


@dataclass(frozen=True, slots=True)
class Inspection:
    """Admission decision and, when allowed, text to pass downstream."""

    decision: Literal["allow", "sanitize", "quarantine", "block"]
    source: str
    risk: Literal["low", "elevated", "high"]
    findings: tuple[str, ...]
    content: str | None
    trust: Literal["untrusted"] = "untrusted"
    schema_version: Literal[1] = 1


def inspect_content(content: str, *, source: str = "unknown", policy: Policy = Policy()) -> Inspection:
    """Inspect up to 64 KiB of text with source metadata supplied by the caller."""
    if not isinstance(source, str) or source not in SOURCES:
        raise ValueError("unknown source kind")
    if not isinstance(content, str):
        raise ValueError("content must be text")
    try:
        too_large = len(content) > MAX_CONTENT_BYTES or len(content.encode("utf-8")) > MAX_CONTENT_BYTES
    except UnicodeEncodeError:
        raise ValueError("content must be valid UTF-8 text") from None
    if too_large:
        raise ValueError("content exceeds the 64 KiB limit")

    cleaned, removed = _NON_PRINTING.subn("", content)
    detection_view = unicodedata.normalize("NFKC", cleaned).casefold()
    detected = tuple(name for name, pattern in _RULES if pattern.search(detection_view))
    findings = detected + (("non_printing_characters",) if removed else ())
    risk = "high" if detected else ("elevated" if removed else "low")

    if source in policy.blocked_sources:
        return Inspection("block", source, risk, (*findings, "source_blocked"), None)
    if detected:
        return Inspection(policy.on_detection, source, risk, findings, None)
    if removed:
        return Inspection("sanitize", source, risk, findings, cleaned)
    return Inspection("allow", source, risk, findings, content)
