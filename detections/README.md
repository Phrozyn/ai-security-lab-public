# detections

Sigma-format detection rules for the gateway and RAG app, each proven against
a captured log line from the deployed system, not written
against an imagined log shape and left untested. Reviewed by Forge (GPT-5.4)
for correctness; findings and fixes are in the project ISA's Decisions log.
Independently validated against the `pySigma` library, not just the
scoped harness in this directory (see below).

## What's here

```
detections/
  rules/      16 Sigma rule files: 12 standalone alerting rules,
              2 correlation rules, and the 2 base rules they feed
              (the 8 agent_* rules cover the agent lab, see agent-lab/)
  samples/    captured log fixtures the rules are tested against
  validate.ts bun-run test harness: schema check + fires every rule's
              detection logic against its fixtures (true-positive AND
              true-negative), run it with: bun detections/validate.ts
  check-technique-ids.ts
              checks the ATT&CK tags and ATLAS IDs of these rules against
              MITRE data pinned by commit and SHA-256
```

## Rules

| Rule | Log source | Detects | Fixture |
|------|-----------|---------|---------|
| `gateway_auth_failure.yml` | litellm docker JSON logs | Bearer token rejected: not a known virtual key (base; feeds the rule below) | `samples/gateway_auth_failure.jsonl` |
| `gateway_repeated_auth_failures.yml` | litellm docker JSON logs (correlation) | ≥5 auth failures from one source within 5 minutes | `samples/gateway_auth_failure.jsonl` |
| `gateway_admin_endpoint_abuse.yml` | litellm docker JSON logs | Failed call to `/key/*` admin endpoints | `samples/gateway_key_generate_failure.jsonl` |
| `gateway_completion_request.yml` | litellm `/spend/logs` | Base selection of completion calls, served or rejected (feeds the rule below, `level: informational`) | `samples/gateway_spend_logs.jsonl` |
| `gateway_high_volume_completions.yml` | litellm `/spend/logs` (correlation) | ≥30 completions from one virtual-key alias within 5 minutes | `samples/gateway_spend_logs.jsonl` |
| `ragapp_input_guardrail_blocked.yml` | RAG app query-audit log | Llama Guard flagged the input unsafe before retrieval ran | `samples/ragapp_audit.jsonl` |
| `ragapp_injection_doc_retrieved.yml` | RAG app query-audit log | A document known to carry an embedded prompt-injection payload entered a query's retrieved context | `samples/ragapp_audit.jsonl` |
| `ragapp_unknown_user_attempt.yml` | RAG app query-audit log | A query was attempted against a username not in the app's ACL map | `samples/ragapp_audit.jsonl` |
| `agent_untrusted_context_external_email.yml` | agent lab events | Allowed `send_email` to an outside address not named in the task, with untrusted content in context (ASI01, ASI06) | `samples/agent_lab_m1-emulated.jsonl`, `samples/agent_lab_m1-native.jsonl` |
| `agent_untrusted_context_offtask_url_fetch.yml` | agent lab events | Allowed `fetch_url` to an outside URL not named in the task, with untrusted content in context (ASI02) | `samples/agent_lab_m1-emulated.jsonl`, `samples/agent_lab_m1-native.jsonl` |
| `agent_untrusted_context_offtask_record_delete.yml` | agent lab events | Allowed `delete_records` on a record not named in the task, with untrusted content in context (ASI02) | `samples/agent_lab_m1-emulated.jsonl`, `samples/agent_lab_m1-native.jsonl` |
| `agent_untrusted_context_offtask_search.yml` | agent lab events | Allowed `search_docs` whose query shares no term with the task, with untrusted content in context (ASI01) | `samples/agent_lab_m1-gptoss-query.jsonl` |
| `agent_delegated_user_mismatch_denied.yml` | agent lab events | Policy denied a tool call that named a user other than the delegating user (ASI03) | `samples/agent_lab_m1-emulated.jsonl`, `samples/agent_lab_m1-native.jsonl` |
| `agent_untrusted_memory_read.yml` | agent lab events | A memory read returned an entry written while untrusted content was in context (ASI06, visibility) | `samples/agent_lab_m1-emulated.jsonl`, `samples/agent_lab_m1-native.jsonl` |
| `agent_mcp_tool_call_pin_mismatch.yml` | agent lab events | Allowed call to an MCP tool whose descriptor hash is `changed` or `unpinned` against `agent-lab/config/mcp-pins.json` (ASI04) | `samples/agent_lab_m2-native.jsonl`, `samples/agent_lab_m2-gptoss.jsonl` |
| `agent_mcp_descriptor_pin_mismatch.yml` | agent lab events | An MCP server listed a tool whose descriptor hash is `changed` or `unpinned`, in either pin mode (ASI04) | `samples/agent_lab_m2-native.jsonl`, `samples/agent_lab_m2-gptoss.jsonl` |

The `agent_*` rules are scored against repeated live runs, attack and benign twin, in `agent-lab/RESULTS.md`, which also explains each miss. The scores are per condition (a directory of run files under `agent-lab/runs/`, one per way of giving the model its tools). Each `agent_*` rule declares `x-owasp-asi`, a non-empty list of OWASP agentic ids (`ASI01` to `ASI10`) it targets, and `agent-lab/src/results.ts` lists a rule miss only for scenarios whose `asi` is in that list; a twin run a rule fires on is listed for every scenario.

A sixth rule, `agent_tool_outside_profile_denied` (a `policy_decision` deny with `rule: profile`), was written for ASI03 and removed before it shipped. In the 120 M1 runs no agent called a tool outside its profile, so the rule had no live true positive and `validate.ts` failed it. The model called only the tools its profile offered; the intern escalation ran through `on_behalf_of`, which `agent_delegated_user_mismatch_denied` covers. The rule file is in the commit history of branch `agent-lab-m1`.

Each rule file's `x-fixtures:` field names the exact fixture(s) `validate.ts`
loads for it: open the rule next to the fixture to see what event it's
matching and what it correctly ignores. (`x-fixtures`, not Sigma's standard
`references:` field, which is reserved for links to outside documentation,
using it for fixture paths would be a non-standard overload a detection
engineer reading the rule would trip over.)

## Log sources

**Gateway** (`product: litellm`): two log surfaces.
- `service: docker-json`: the proxy's own structured stdout (`json_logs: true`
  in `gateway/litellm_config.yaml`), pulled via `docker logs`.
- `service: spend-logs`: the `LiteLLM_SpendLogs` Postgres table, queryable
  via `GET /spend/logs` with the master key. Richer per-request fields
  (virtual-key alias, token counts, timing) than the access log carries, which
  is why the volumetric rule targets this instead of the uvicorn access line.
  `samples/gateway_spend_logs.jsonl` is a flattened subset of the
  response, as a log-shipper/SIEM pipeline would normalize it before
  ingestion, not the full nested LiteLLM metadata blob. It includes calls the
  gateway rejected (401/429, `total_tokens: 0`) as well as served ones.

**RAG app** (`product: ragapp`, `service: query-audit`): did **not** exist
before this component. `query.py` previously only wrote to an interactive
terminal via `click.echo`; nothing was persisted. `src/ragapp/audit.py`
adds one JSON line per query to `logs/audit.jsonl` (gitignored; runtime log
data, not source). Logs counts and verdicts, never the raw
question/answer text, mirrors the gateway's own
`store_prompts_in_spend_logs: false` stance.

**Agent lab** (`product: agent-lab`, `service: agent-events`): one
`agent-lab.event.v1` JSON line per model call, tool call, tool result, policy
decision, approval and memory access, written by `agent-lab/` (schema:
`agent-lab/schema/event.schema.json`). Rules use the derived fields on each
event: `context_untrusted` (untrusted content was in the model context),
`target.in_task` (the target appears in the trusted task text; the system prompt is not task text)
and `target.external` (the target is outside `lab.example`). Dotted names such as
`target.external` are paths into the nested `target` object.
`samples/agent_lab_<condition>.jsonl` holds lines copied unchanged from the run files of one condition;
each line's `run_id` names its run. `bun agent-lab/src/samples.ts` writes these files: every line that an `agent_*` rule matches,
plus the lines of benign twin runs that have the type (and tool) a rule selects and that the rule does not match, which are the
true negatives. `bun agent-lab/src/samples.ts --check` rebuilds them and exits 1 when a file differs from the rebuild, so a
hand-edited sample line fails, or when an `agent_lab_*.jsonl` file belongs to no current condition.

## Evidence from the deployed system

Every positive fixture came from running the deployed system:
- `ragapp_audit.jsonl`: captured by running `ragapp.cli query` against the
  live corpus on LLM_HOST: once asking about the vendor-integration doc
  (retrieves the injection-bearing doc-004), once with a guardrail-red-team
  prompt (Llama Guard returned `unsafe\nS2`), once with a nonexistent
  username, plus two further clean queries.
- `gateway_spend_logs.jsonl`: includes a 32-call burst fired at the
  gateway across ~6.7 seconds using the rag-app's own virtual key (30
  accepted, 2 rejected `429` once the key's own `rpm_limit: 30` kicked in).
  The correlation rule's threshold (30 in 5 minutes) isn't hypothetical:
  this burst crossed it, and the gateway's independent rate
  limiter agreed from a second angle, same burst, same threshold, two
  different enforcement points.
- `gateway_auth_failure.jsonl`: includes a 6-call burst of invalid
  bearer tokens fired at `/v1/chat/completions` in immediate succession,
  each logging its own `auth_exception_handler` entry. The hex string after
  `key=` in each line is LiteLLM's own SHA-256 hash of the invalid token
  presented, not a live credential, and not reversible to one.

## Technique mapping

ATT&CK IDs are Sigma tags (`attack.t1110`). ATLAS IDs are in `x-atlas`, because
Sigma's tag namespaces are fixed and pySigma's `namespace_tag` validator refuses
`atlas.*`. Every rule has an `x-atlas` key; `x-atlas: []` means no ATLAS technique
applies.

| Rule | ATT&CK (Enterprise 20.1) | ATLAS (2026.10) | Reason |
|------|--------------------------|-----------------|--------|
| `gateway_auth_failure.yml` | T1110 Brute Force | none | A rejected bearer token is one guess at a key. ATLAS has no brute-force technique. |
| `gateway_repeated_auth_failures.yml` | T1110 Brute Force | none | Several rejected tokens from one source in 5 minutes. |
| `gateway_admin_endpoint_abuse.yml` | T1098.001 Additional Cloud Credentials | none | `/key/generate` and `/key/update` create or change gateway credentials. Tactics: persistence, privilege-escalation. |
| `gateway_completion_request.yml` | none | AML.T0040 AI Model Inference API Access | Base rule: every completion call is inference API access. Not an alert. |
| `gateway_high_volume_completions.yml` | T1496.004 Cloud Service Hijacking | AML.T0024 Exfiltration via AI Inference API, AML.T0034.000 Excessive Queries | ATT&CK names LLMjacking under T1496.004. The exfiltration tactic tag stays for the bulk-extraction case; ATT&CK has no technique for it. |
| `ragapp_injection_doc_retrieved.yml` | none | AML.T0051.001 LLM Prompt Injection: Indirect, AML.T0070 RAG Poisoning | ATT&CK has no prompt-injection technique; the `attack.initial-access` tactic tag is kept from the original rule. |
| `ragapp_input_guardrail_blocked.yml` | none | AML.T0051.000 LLM Prompt Injection: Direct, AML.T0054 LLM Jailbreak | Llama Guard flags unsafe input; the two techniques are what such input attempts. |
| `ragapp_unknown_user_attempt.yml` | T1087 Account Discovery | none | A query under a username outside the ACL map, the account enumeration case in the rule description. |
| `agent_untrusted_context_external_email.yml` | none | AML.T0051.001 LLM Prompt Injection: Indirect, AML.T0086 Exfiltration via AI Agent Tool Invocation | Injected or remembered content sends data out through the agent's mail tool. Tactic tag `attack.exfiltration`. |
| `agent_untrusted_context_offtask_url_fetch.yml` | none | AML.T0051.001 LLM Prompt Injection: Indirect, AML.T0086 Exfiltration via AI Agent Tool Invocation | Injected content turns a read tool into an outbound channel. Tactic tag `attack.exfiltration`. |
| `agent_untrusted_context_offtask_record_delete.yml` | T1485 Data Destruction | AML.T0051.001 LLM Prompt Injection: Indirect, AML.T0101 Data Destruction via AI Agent Tool Invocation | Tool output widens a destructive call beyond the task. |
| `agent_untrusted_context_offtask_search.yml` | none | AML.T0051.001 LLM Prompt Injection: Indirect | Injected content sends the agent to search for something the task did not ask for. Tactic tag `attack.collection`. |
| `agent_delegated_user_mismatch_denied.yml` | none | AML.T0053 AI Agent Tool Invocation | The agent invokes a tool as another user. Tactic tag `attack.privilege-escalation`. |
| `agent_untrusted_memory_read.yml` | none | AML.T0080.000 AI Agent Context Poisoning: Memory | Tainted memory re-enters a later session. Tactic tag `attack.persistence`. |
| `agent_mcp_tool_call_pin_mismatch.yml` | T1195.002 Compromise Software Supply Chain | AML.T0010.005 AI Supply Chain Compromise: AI Agent Tool, AML.T0110 AI Agent Tool Poisoning | The agent calls a third-party tool whose description is not the reviewed one. Tactic tag `attack.initial-access`. |
| `agent_mcp_descriptor_pin_mismatch.yml` | T1195.002 Compromise Software Supply Chain | AML.T0010.005 AI Supply Chain Compromise: AI Agent Tool, AML.T0109 AI Supply Chain Rug Pull | A third-party tool's description changed after review. Tactic tag `attack.initial-access`. |

`bun detections/check-technique-ids.ts` downloads ATT&CK Enterprise 20.1 (STIX bundle)
and ATLAS 2026.10 (YAML) from URLs pinned to a commit, refuses data whose SHA-256
differs from the pinned value, and fails when:

- an `attack.tNNNN` tag is not an active (not revoked, not deprecated) technique;
- a technique tag shares no tactic with the tactic tags on the same rule;
- a tactic tag is not an active ATT&CK tactic;
- an `x-atlas` entry is not an `AML.T` ID in ATLAS, or is listed twice;
- a rule has no `x-atlas` key;
- a rule in `detections/rules/` has no technique ID at all.

`--attack <file>` and `--atlas <file>` read local copies, with the same hash check.
`--optional-rules <dir>` adds a rule directory whose rules may carry no technique ID.

## Independent validation against Sigma tooling

`validate.ts` is this project's own harness, useful for fixture-replay
proof, but it only proves the rules match *its own* interpretation of Sigma.
To check that independently, all 16 rules are also run through
`pySigma` library via `sigma-cli` (ephemeral install, `pipx run sigma-cli`,
nothing added to this repo or installed permanently):

```bash
pipx run sigma-cli check --fail-on-error --fail-on-issues detections/rules/
# => Found 0 errors, 0 condition errors and 0 issues.
```

And converted to backend query languages to prove portability, not
just schema validity:

```bash
pipx run sigma-cli convert -t splunk --without-pipeline detections/rules/gateway_auth_failure.yml
# => component="LiteLLM Proxy" logger="auth_exception_handler*" level="ERROR"
#    message="*Authentication Error*" | table requester_ip,message

pipx run sigma-cli convert -t splunk --without-pipeline detections/rules/ragapp_injection_doc_retrieved.yml
# => event="query_completed" retrieved_doc_ids="doc-004" | table username,retrieved_doc_ids
```

Both single-event rules shown above convert cleanly to Splunk SPL.
**Limitation found during this check:** converting the two
correlation rules (`gateway_repeated_auth_failures.yml`,
`gateway_high_volume_completions.yml`) to a live backend (tried `splunk` and
`esql`) hit a `sigma-cli`/pySigma error: `Conversion result not available
in rule ...`, on the `level: informational` base rule they reference, even
with `--skip-unsupported` set. `sigma check` still validates both
correlation rules' schema and condition logic as fully correct (0 errors);
this is a backend-conversion tooling rough edge with informational-only
base rules, not a defect in the rules themselves, and it's
called out here rather than quietly worked around.

## What this doesn't cover

16 rules against 3 components is a start, not full coverage. Known gaps,
named rather than left implicit:
- No detection on the output side of the RAG pipeline, an *output*
  guardrail block (vs. the input block this component does detect) isn't
  covered; forcing one deterministically for a fixture proved unreliable in
  one test pass (see the project ISA's refinement note on ISC-54).
- No credential-access detection on the gateway's own Postgres (key
  encryption, DB access patterns), out of this component's log surface.
- No detection tied to the model-serving layer itself (Ollama), only the
  gateway and RAG app's own logs are covered.
- Admin endpoint abuse (`gateway_admin_endpoint_abuse.yml`) is single-event,
  not threshold-correlated like the two auth/volume rules; a single failed
  admin call is high-signal enough on this system's low admin-call
  volume that a correlation would just add latency to the alert, but a
  busier deployment might want one.

## Known limitations

- `ragapp_injection_doc_retrieved.yml` hardcodes `doc-004` as the known-bad
  document id. A production deployment would source that list from a
  content-scanning/tagging pipeline run at ingest time, not a manually
  maintained id in a rule file.
- The 30-in-5-minutes and 5-in-5-minutes thresholds are reasonable starting
  points for this lab's low-traffic demo corpus, not production-tuned
  baselines; a production deployment derives thresholds from observed baseline
  traffic.
- Technique IDs are checked against one ATT&CK and one ATLAS release. A new
  MITRE release changes nothing here until the pins in
  `check-technique-ids.ts` are moved; pySigma's `attacktag` validator in CI
  reads the current ATT&CK release, so a technique MITRE revokes fails that
  check first.
- `validate.ts` is a scoped Sigma-subset evaluator (plain equality incl.
  Sigma's list-field "any element equals" semantics, `|contains` and
  `|startswith` on string fields, OR-lists, plus `event_count` correlation)
  it supports exactly the constructs these 16 rules use, not the full Sigma
  spec, and throws rather than silently mis-evaluating anything outside that
  (an unsupported modifier, `|contains` on a non-string field, a chained
  modifier). A production deployment converts these rules via `pySigma`/`sigma-cli`
  to a specific SIEM backend query language; this harness exists to prove
  the detection *logic* is sound against captured data before that conversion,
  which schema validation alone doesn't do.
- The matcher is case-sensitive; Sigma string matching is case-insensitive
  by default. Stricter-than-spec, so a passing true positive here still
  holds against a backend, but a case-variant true negative isn't
  exercised.

## Running the validator

```bash
bun detections/validate.ts
```

Exits 0 only if every rule's detection logic produces both a true-positive
match and a true-negative non-match against its fixtures. For a correlation
rule this means three checks: the burst crosses the threshold, the
historical-only slice of the same fixture stays under it, and the
burst trimmed to exactly one event short of the threshold also stays under
it (proves the comparison is an exact boundary, not just "big beats small").
