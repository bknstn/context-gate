# ContextGate

**Security gateway for AI agents.**

Inspect untrusted content before it enters an agent's context. ContextGate applies local, deterministic checks to external plain text, reports the signals it found, and decides whether to admit, sanitize, quarantine, or block it.

## Quick start

Python 3.11 or newer. From a checkout, run the CLI directly or install it in a virtual environment with `python -m pip install .` to use the `contextgate` command.

```sh
printf '%s\n' 'The delivery window has moved to Friday.' | python3 -m contextgate inspect --source email
```

```json
{
  "decision": "allow",
  "source": "email",
  "risk": "low",
  "findings": [],
  "content": "The delivery window has moved to Friday.\n",
  "trust": "untrusted",
  "schema_version": 1
}
```

The CLI reads UTF-8 text from stdin and accepts up to 64 KiB per input. It writes one JSON decision to stdout and exits `0` for every valid decision, including `block`. Invalid input or configuration exits nonzero without a decision. The runtime must check the exit status, schema version, and decision before it uses the output.

## Decisions

| Decision | What the caller receives |
| --- | --- |
| `allow` | The original text. Pass it downstream as untrusted data. |
| `sanitize` | Text with selected non-printing and directional formatting characters removed. Pass it downstream as untrusted data. |
| `quarantine` | `content: null`. Keep it out of the agent's context and review through the host application's own workflow. |
| `block` | `content: null`. The caller withholds the input. |

Findings are stable rule identifiers. `risk` reports the signals found in the content. `low` means no current rule matched, `elevated` means selected Unicode or ASCII characters were removed, and `high` means a phrase rule matched. The rules cover common instruction-override and system-prompt disclosure phrases in English and Russian. Known phrases can occur in ordinary text, and other prompt injections can pass.

## Policy

The application supplies the source kind from its own connector metadata. Supported kinds are `email`, `web`, `document`, `tool_output`, and `unknown` (the default). Every kind stays `untrusted`.

Use `--policy /path/to/policy.json` to load operator-controlled rules. By default, phrase matches are quarantined and no source kinds are blocked. A source block takes precedence over other decisions.

```json
{
  "on_detection": "block",
  "blocked_sources": ["unknown"]
}
```

`on_detection` accepts `quarantine` or `block`. All policy fields are optional. Unknown fields and unknown source kinds are rejected.

## Integrate with an agent

Call the gate immediately after fetching external text and before sending any of that text to a model or a downstream ranking system. The host owns source labels and policy settings. Withhold the text on errors and on `quarantine` or `block`. ContextGate does not store quarantined material.

```python
from contextgate import inspect_content

result = inspect_content("The delivery window has moved to Friday.", source="email")
if result.decision in {"allow", "sanitize"}:
    external_data = {"source": result.source, "trust": result.trust, "text": result.content}
    # Pass external_data to your application's untrusted-data channel.
```

Keep external text out of system instructions and authorization metadata. Enforce tool permissions and human approval separately, immediately before sensitive actions. For example, admitting an email for summarization grants no permission to forward it.

ContextGate runs without network access or runtime dependencies. It accepts extracted plain text and applies phrase checks and limited character cleanup. The host is responsible for parsing email, HTML, documents, and attachments, and for handling any other forms of external content.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

[MIT license](LICENSE).
