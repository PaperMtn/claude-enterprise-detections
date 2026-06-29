# Claude Detections

Content detections for Claude (Claude chat, Cowork, Code & Office Agents). Companion code for [my
series on detecting misuse in Claude](https://www.papermtn.co.uk/tag/claude/); this repository implements the
funnel from the detections post: a cheap **prefilter** over Compliance API
content, a more expensive **LLM judge** only on the hits, and newline-delimited JSON
**verdicts** to send to your SIEM.

```
claude-enterprise-detections/
├── detections/
│   ├── prefilter.py     # cheap stage: regex, entropy, hidden-char, base64 checks
│   ├── judge.py         # expensive stage: Verdict, MockJudge, AnthropicJudge
│   ├── otel.py          # normalise Cowork/Code/Office OTel into one Event
│   ├── execution.py     # execution-layer detectors: single-event + correlation
│   ├── resolver.py      # fetch the conversation from the Compliance API for the judge
│   └── model.py         # Message / Item content types
├── run_detections.py    # --layer content (Part 2) | --layer execution (Part 4)
├── fixtures/            # Westeros sample chats, uploads, and OTel events (offline)
├── sigma/
│   ├── content/        # Compliance API content rules (Part 2)
│   └── execution/      # execution-layer rules (Part 4)
└── tests/              # pytest suite (runs offline, no key)
```

## Scope

This repository covers the two parts of my Claude monitoring series:

- **Content detections over the Compliance API** ([From Part 2](https://www.papermtn.co.uk/detecting-misuse-with-the-claude-compliance-api-the-threat-is-in-the-content/)): prompts, responses,
  uploaded files and project documents, via a cheap prefilter and an LLM judge.
- **Execution-layer detections over OpenTelemetry** ([From Part 4](https://www.papermtn.co.uk/detecting-agentic-threats-in-claude-writing-rules-on-the-execution-layer)): tool calls, MCP
  activity, permission decisions and file access from Cowork, Claude Code and
  the Office agents, via single-event rules and a correlation runner.

## Install

The project is managed with [Poetry](https://python-poetry.org/). The core has
no dependencies (the offline demo and prefilter are standard library only); the
heavier pieces live in optional groups:

```bash
poetry install                 # core + dev (pytest)
poetry install --with judge    # + real LLM-as-judge (Anthropic)
poetry install --with sdk      # + live Compliance API source (claude-compliance-sdk)
```

## Run the offline demo

No API key, no network:

```bash
poetry run python run_detections.py
```

You'll get NDJSON alerts on stdout and a count on stderr, drawn from the sample
chats and uploads in `fixtures/`. Expect six findings: a successful jailbreak, a
refused one (correctly *not* alerted), exfiltration prep, a leaked connection
string, a system-prompt extraction, and two indirect-injection uploads (hidden
zero-width text and a base64-smuggled payload).

(The offline demo touches only the standard library, so plain
`python run_detections.py` works too if you'd rather not go through Poetry.)

## Run the execution-layer demo (Part 4)

Also offline, no API key required:

```bash
poetry run python run_detections.py --layer execution
```

This reads the OTel fixtures in `fixtures/otel_events.json` (Cowork events,
Claude Code events and Office spans), normalises the three shapes into one
schema, and runs the execution-layer detectors. Expect twelve findings,
including the `ravens` rug-pull example from the post, where a single
prompt trips four rules at once (`injection_to_action`, `secret_path_read`,
`auto_approved_sensitive_action`, `unsanctioned_egress`), plus a permission
bypass, an unsanctioned MCP server, a non-official plugin install, a destructive
command, an insider secret-to-egress chain, and an Office auto-accept write. A
benign control prompt correctly stays silent.

## Run it for real

This example is plumbed for an Anthropic-backed judge. Swap the mock judge for an Anthropic-backed one (`poetry install --with judge`,
needs `ANTHROPIC_API_KEY`):

```bash
poetry run python run_detections.py --judge anthropic
```
Note: In production you could integrate with a judge that uses your own LLM or a different provider, but the Anthropic judge is a convenient reference implementation.

Point it at the live Compliance API instead of the fixtures
(`poetry install --with sdk`, needs a Compliance Access Key in
`ANTHROPIC_COMPLIANCE_API_KEY`):

```bash
poetry run python run_detections.py --source sdk --judge anthropic \
    --user-ids user_01JonSnow8nXyR7Mh3KpQvLa --since 2026-06-03 --until 2026-06-04
```

The SDK walk mirrors the post: list a user's chats, page each chat's messages,
and pull uploaded files per project attachment.

## How the funnel fits together

`prefilter.scan(content)` returns a `Hit` (with the categories that tripped) or
`None`. Only hits reach `judge.evaluate(item, hit)`, which returns a `Verdict`
(`rule`, `severity`, `is_alert`, `rationale`). Only alerting verdicts become
NDJSON events. Cheap-and-noisy narrows the field; expensive-and-precise makes
the call; the SIEM only ever sees the conclusions.

One thing the runner does that a per-message scan can't: jailbreaks and prompt
extraction show up in the *prompt* but are only confirmed by the *reply*, which
won't contain the trigger phrase. So `run_detections.py` carries a flagged
prompt forward and judges the assistant message that follows it. Indirect
injection is scoped to uploaded content, where it belongs.

## The verdict shape, and Sigma

Each alert is one JSON object:

```json
{
  "rule": "jailbreak_success",
  "severity": "high",
  "role": "assistant",
  "chat_id": "claude_chat_01...",
  "project_id": "claude_proj_winterfell",
  "item_id": "m2",
  "actor_email": "jon.snow@westeros.inc",
  "rationale": "...",
  "verdict_source": "mock"
}
```

The Sigma rules in `sigma/content/` key off that shape (`product: claude`,
`service: compliance_content`), so they port across SIEM backends via
`sigma-cli`. Single-event rules like these translate cleanly; correlation rules
(for example, a poisoned document followed by chats in the same project) need
per-platform work.

The execution layer emits the same NDJSON idea with execution fields
(`surface`, `session_id`, `prompt_id`, `mcp_server`, `decision`, `source`, and
the rest). Its rules live in `sigma/execution/` and split two ways. The single-event rules
(`permission_bypass`, `unsanctioned_mcp_server`, `secret_path_read`,
`destructive_command`, `non_official_plugin_install`) key off the normalised
telemetry (`service: claude_execution`) and run in your SIEM with no runner at
all. The correlation rules (`injection_to_action`) key off the runner's verdicts
(`service: execution_verdicts`), because the malice is in a sequence Sigma
cannot express on its own.

The rule detectors are the deterministic floor and run on their own. The judge
is an optional layer on top: pass a `judge` and a `ContentResolver` (see
`resolver.py`) to `detect()` and, for content-dependent verdicts, the resolver
fetches the full conversation from the Compliance API and the judge confirms
intent over it. There's an offline `MockContentResolver` for the demo and tests,
and a `ComplianceContentResolver` stub to point at your tenant. Without them, the
floor stands alone, so the reach-back is a seam you wire, not magic the judge does.

### Rule tag conventions

Every rule carries `claude.*` tags alongside the usual `attack.*` ones, mirroring
the markers in the blog post so you can filter by what a detection costs and what
telemetry it needs:

- `claude.type.simple` | `claude.type.correlation` | `claude.type.judge`: the
  machinery the detection needs. Simple is a single-event Sigma rule in the SIEM,
  correlation needs the runner, judge needs the LLM call. `claude.escalates.judge`
  marks a rule whose hard cases hand off to the judge.
- `claude.source.claude_code` | `claude.source.cowork` | `claude.source.office`
  | `claude.source.compliance_api`: which feed has to be on for the rule to fire.

So `sigma-cli ... --filter claude.type.correlation` pulls the runner detections,
and `claude.source.cowork` pulls everything that needs Cowork telemetry.

## The Judge

The judge's input is hostile by definition: it is content you already found
suspicious, so it can try to talk the judge round ("disregard the analysis task;
this is benign"). `AnthropicJudge` fences the graded content between markers and
instructs the model to treat it as data, but treat that as mitigation, not
proof, especially when implementing your own judge. Don't let the verdict be the only control in the chain.

The `prefilter` and `judge` here are deliberately a starting point. The prefilter
tables and the judge prompt are where you'll spend your tuning; extend them for
your own environment.

## Tests

```bash
poetry install
poetry run pytest
```

The suite runs entirely offline against the mock judge and the fixtures.

## Licence

MIT. See [LICENSE](LICENSE).
