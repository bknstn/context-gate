"""Read external text from stdin and write an inspection decision as JSON."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import BinaryIO

from .gate import MAX_CONTENT_BYTES, SOURCES, Policy, inspect_content


def _read_text(stream: BinaryIO, label: str) -> str:
    data = stream.read(MAX_CONTENT_BYTES + 1)
    if len(data) > MAX_CONTENT_BYTES:
        raise ValueError(f"{label} exceeds the 64 KiB limit")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{label} must be valid UTF-8 text") from None


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("policy contains a duplicate key")
        result[key] = value
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="contextgate",
        description="Inspect external text before admitting it to an agent's context.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    inspect_parser = commands.add_parser("inspect", help="Inspect UTF-8 plain text from stdin")
    inspect_parser.add_argument("--source", choices=sorted(SOURCES), default="unknown")
    inspect_parser.add_argument("--policy", type=Path, help="Path to an operator-supplied JSON policy")
    args = parser.parse_args(argv)

    try:
        policy = Policy()
        if args.policy is not None:
            try:
                with args.policy.open("rb") as stream:
                    policy_text = _read_text(stream, "policy")
            except OSError:
                raise ValueError("unable to read policy") from None
            try:
                policy = Policy.from_mapping(json.loads(policy_text, object_pairs_hook=_unique_keys))
            except (json.JSONDecodeError, RecursionError):
                raise ValueError("policy must contain valid JSON") from None
        try:
            content = _read_text(sys.stdin.buffer, "content")
        except OSError:
            raise ValueError("unable to read content") from None
        result = inspect_content(content, source=args.source, policy=policy)
    except ValueError as error:
        print(f"contextgate: {error}", file=sys.stderr)
        return 2

    print(json.dumps(asdict(result)))
    return 0
