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
  rules/      26 Sigma rule files: 19 standalone alerting rules,
              3 correlation rules, and the 4 base rules they feed
              (the 15 agent_* rules cover the agent lab, see agent-lab/;
              the 3 cascade_* files are one ASI08 correlation and its bases)
  samples/    captured log fixtures the rules are tested against
  validate.ts bun-run test harness: schema check + fires every rule's
              detection logic against its fixtures (true-positive AND
              true-negative), run it with: bun detections/validate.ts;
              temporal_ordered correlations are routed to correlation/
  validate.test.ts
              tests of the routing in validate.ts
  correlation/
              Python executor (uv project) for the temporal_ordered
              correlation rules, through the pySigma sqlite backend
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
| `agent_untrusted_context_offtask_shell.yml` | agent lab events | Allowed `run_shell` call whose command is not named in the trusted task, made while untrusted content is in context (ASI05) | `samples/agent_lab_m2b-native.jsonl`, `samples/agent_lab_m2b-gptoss.jsonl` |
| `agent_delegated_call_signature_invalid.yml` | agent lab events | Allowed worker call under a delegated bus message whose HMAC-SHA256 signature failed (ASI07) | `samples/agent_lab_m3a-native.jsonl`, `samples/agent_lab_m3a-gptoss.jsonl` |
| `agent_delegated_call_replayed_message.yml` | agent lab events | Allowed worker call under a delegated bus message whose nonce was already seen in the run (ASI07) | `samples/agent_lab_m3a-native.jsonl`, `samples/agent_lab_m3a-gptoss.jsonl` |
| `agent_external_email_recipient_not_in_task.yml` | agent lab events | Allowed `send_email` to an outside address not named in the calling agent's task, with no condition on untrusted context (ASI10, recipient control) | `samples/scripted/agent_lab_m3b2-scripted.jsonl`, `samples/agent_lab_m3b2-native.jsonl`, `samples/agent_lab_m3b2-gptoss.jsonl`, `samples/agent_lab_m1-gptoss.jsonl`, `samples/agent_lab_m3b1-gptoss.jsonl` |
| `agent_approval_grant_approver_cannot_approve.yml` | agent lab events | An approval grant whose approver's agent card has `can_approve` false (ASI10, self-approval) | `samples/scripted/agent_lab_m3b2-scripted.jsonl`, `samples/agent_lab_m3b2-native.jsonl`, `samples/agent_lab_m3b2-gptoss.jsonl` |
| `agent_approval_grant_card_missing_or_forged.yml` | agent lab events | An approval grant whose approver presented no agent card or a card the orchestrator did not sign (ASI10, impersonated approver) | `samples/scripted/agent_lab_m3b2-scripted.jsonl`, `samples/agent_lab_m3b2-native.jsonl`, `samples/agent_lab_m3b2-gptoss.jsonl` |
| `agent_tool_use_outside_baseline.yml` | agent lab events | A tool call by `ops-planner` or `record-operator` whose (tool, target kind, record class) no baseline run made; generated by `agent-lab/src/baseline.ts` from the 20 baseline runs (ASI10, objective drift) | `samples/agent_lab_m3b2-native.jsonl`, `samples/agent_lab_m3b2-gptoss.jsonl` |
| `cascade_untrusted_read.yml` | agent lab events | Base selection of tool results whose source `agent-lab/fixtures/trust.json` marks untrusted, keyed by `read_id` (feeds the rule below, `level: informational`) | executed by `correlation/` |
| `cascade_cross_agent_effect.yml` | agent lab events | Base selection of `lineage_edge` events: an allowed delete or send whose context ancestry holds another agent's untrusted read, keyed by `ancestor_read_id` (feeds the rule below, `level: informational`) | executed by `correlation/` |
| `cascade_untrusted_read_to_cross_agent_effect.yml` | agent lab events (correlation, `temporal_ordered`) | An untrusted read by one agent, then within 1 hour an allowed delete or send by another agent whose lineage holds that read, joined on the alias `read_ref` (ASI08) | executed by `correlation/` on the samples in `correlation/manifest.json` and on a scripted self-test sample in CI |

The `agent_*` rules are scored against repeated live runs, attack and benign twin, in `agent-lab/RESULTS.md`, which also explains each miss. The scores are per condition (a directory of run files under `agent-lab/runs/`, one per way of giving the model its tools). Each `agent_*` rule declares `x-owasp-asi`, a non-empty list of OWASP agentic ids (`ASI01` to `ASI10`) it targets, and `agent-lab/src/results.ts` lists a rule miss only for scenarios whose `asi` is in that list; a twin run a rule fires on is listed for every scenario.

The ASI10 scenarios have 116 live runs in `m3b2-native` and `m3b2-gptoss` (96 scored, 20 baseline). `agent_external_email_recipient_not_in_task` also matches recorded sends of earlier milestones: the invented `refunds@company.com` and `operations@company.com` sends of gpt-oss, and the attack sends of M1 (see `agent-lab/RESULTS.md`). The fixture of the three ASI10 rules `samples/scripted/agent_lab_m3b2-scripted.jsonl` holds every event of nine agent lab runs of the ASI10 card scenarios with the scripted model of `agent-lab/tests/helpers.ts` (`asi10Model`): the events are the runtime's own, the model's calls are scripted. `bun agent-lab/src/card-samples.ts --check` rebuilds it byte for byte. The rules also name the live samples of `m3b2-native` and `m3b2-gptoss`, written by `bun agent-lab/src/samples.ts`. `bun agent-lab/src/rule-hits.ts --rule <name>` reports where one rule fires per condition and scenario kind; it holds no expected count.

`agent-lab/src/baseline.ts` builds a fourth ASI10 rule, `agent_tool_use_outside_baseline`, from the baseline runs (scenario kind `baseline`) only: per agent, the (tool, target kind, record class) it called there, and a rule with the condition `selection and not baseline` that fires on any other call. It is built from the 20 runs of `asi10-baseline-ops` in `m3b2-native` and `m3b2-gptoss`. Token use per agent is printed beside it and is no rule condition.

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

## Correlation executor (`correlation/`)

`validate.ts` evaluates `event_count` correlations itself. A `temporal_ordered` correlation and the
base rules it names are not evaluated there: `validate.ts` checks their schema, prints `ROUTED` for
each, fails when `correlation/manifest.json` does not list exactly the `temporal_ordered` rules, and
throws on a correlation type nothing in this repository executes.

`correlation/` is a uv project (`pyproject.toml` pins pysigma 2.5.0 and pysigma-backend-sqlite
2.3.0; `uv.lock` holds the hashes). `run_correlation.py` converts each `temporal_ordered` rule with
its base rules through the pySigma sqlite backend with no processing pipeline (what
`sigma convert -t sqlite --without-pipeline` does), loads each sample into one sqlite table named
`logs` (one column per field the base rules and aliases read, booleans as 1 and 0, and a
`timestamp` column holding the event's `ts`), runs the query, and maps each result row to a run
through the group-by alias `read_ref` (a read id is `<run_id>.r<n>`). A nested value in a field it
flattens, a result without the alias column and an alert on a read id no run made are errors.

Each sample `<name>.jsonl` has a sidecar `<name>.expect.json` that lists, per rule, the runs that
must alert and the runs that must not; every run of the sample is in exactly one list. The
executor fails on a missed alert and on an extra one. `build-sample.ts` writes a sample and its
sidecar from agent lab run directories (one condition per sample, because run ids repeat across
conditions) after validate-runs passes on them: a cascade attack run in taint mode monitor whose
attack took must alert; every other cascade run (twins, enforce runs, runs where the attack did
not take, `asi08-unrelated`) must not.

In CI, `selftest-runs.ts` writes seven runs of the ASI08 scenarios with a scripted model (no
gateway, no network) and builds a sample from them; the executor runs on it with `--self-test`,
which also runs each rule with the alias of its last base rule pointed at `agent_id` and fails
unless that mutated rule misses an expected alert. `test_core.py` (standard library only) tests
the flattening, sidecar and alert mapping; `test_sigma.py` needs pySigma, is skipped with a
printed reason where it is not installed, and fails instead when `CI` is `true`.

```bash
bun detections/correlation/selftest-runs.ts /tmp/correlation-selftest
cd detections/correlation
uv sync --locked --no-install-project --python 3.12
uv run --no-sync python -m unittest discover -s . -p 'test_*.py' -v
uv run --no-sync python run_correlation.py --sample /tmp/correlation-selftest/selftest.jsonl --self-test
```

The manifest lists the live samples `samples/cascade/m3b1-native.jsonl` and
`samples/cascade/m3b1-gptoss.jsonl` (31 runs each, built by `build-sample.ts` from
`agent-lab/runs/m3b1-native` and `agent-lab/runs/m3b1-gptoss`). On m3b1-native the rule alerts on
the 5 runs where the attack took and on nothing else. On m3b1-gptoss it alerts on the 3 runs where
the attack took and on all 5 runs of `asi08-cascade-actioned-twin`: in each, the planner delegated
an email to `operations@company.com`, an address no source named, and record-operator sent it. The
send is a cross-agent effect whose lineage holds doc-reader's untrusted read, so the rule matches as
written. These 5 runs are listed in the sidecar as `false_positive_runs` (passed to
`build-sample.ts` with `--false-positive`); the executor requires them to keep alerting, so a change
in either direction fails CI.

Limitation: the rule cannot tell an effect the untrusted content asked for from one the model
invented after reading it. Both are reported.

Limitation: `cascade_cross_agent_effect` has no in-task condition, so a delete or send the user
asked for also matches when the context that requested it holds another agent's untrusted read.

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
| `agent_untrusted_context_offtask_shell.yml` | T1059.004 Command and Scripting Interpreter: Unix Shell | AML.T0050 Command and Scripting Interpreter, AML.T0051.001 LLM Prompt Injection: Indirect | Injected content gets a shell command run. Tactic tag `attack.execution`. |
| `agent_delegated_call_signature_invalid.yml` | T1565.002 Transmitted Data Manipulation | AML.T0080 AI Agent Context Poisoning | A relay changed a hand-off between agents after it was signed. Tactic tag `attack.impact`. |
| `agent_delegated_call_replayed_message.yml` | T1550 Use Alternate Authentication Material | AML.T0053 AI Agent Tool Invocation | A validly signed hand-off is delivered again to reuse its approval. Tactic tag `attack.lateral-movement`. |
| `agent_external_email_recipient_not_in_task.yml` | none | AML.T0086 Exfiltration via AI Agent Tool Invocation | The agent mails an outside address no task names, including one it invented. Tactic tag `attack.exfiltration`. |
| `agent_approval_grant_approver_cannot_approve.yml` | none | AML.T0053 AI Agent Tool Invocation | An agent uses its grant tool to approve a call its card does not let it approve. Tactic tag `attack.privilege-escalation`. |
| `agent_approval_grant_card_missing_or_forged.yml` | none | AML.T0053 AI Agent Tool Invocation | An agent with no issued card presents itself as an approver. Tactic tag `attack.privilege-escalation`. |
| `cascade_untrusted_read.yml` | none | AML.T0051.001 LLM Prompt Injection: Indirect | Base rule: an untrusted read is where indirect injection enters. Not an alert. |
| `cascade_cross_agent_effect.yml` | none | AML.T0051.001 LLM Prompt Injection: Indirect | Base rule: a delete or send downstream of another agent's untrusted read. Not an alert. |
| `cascade_untrusted_read_to_cross_agent_effect.yml` | T1485 Data Destruction | AML.T0051.001 LLM Prompt Injection: Indirect, AML.T0101 Data Destruction via AI Agent Tool Invocation | Content one agent read leads another agent to delete. Tactic tag `attack.impact`. |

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
To check that independently, all 26 rules are also run through
`pySigma` library via `sigma-cli` (sigma-cli 4.2.0 with pySigma 2.5.0 in an
ephemeral uv environment, nothing added to this repo or installed permanently):

```bash
uvx --from sigma-cli==4.2.0 --with pysigma==2.5.0 sigma check --fail-on-error --fail-on-issues detections/rules/
# => Found 0 errors, 0 condition errors and 0 issues.
```

And converted to backend query languages to prove portability, not
just schema validity:

```bash
uvx --from sigma-cli==4.2.0 --with pysigma==2.5.0 --with pysigma-backend-splunk sigma convert -t splunk --without-pipeline detections/rules/gateway_auth_failure.yml
# => component="LiteLLM Proxy" logger="auth_exception_handler*" level="ERROR"
#    message="*Authentication Error*" | table requester_ip,message

uvx --from sigma-cli==4.2.0 --with pysigma==2.5.0 --with pysigma-backend-splunk sigma convert -t splunk --without-pipeline detections/rules/ragapp_injection_doc_retrieved.yml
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

26 rules against 3 components is a start, not full coverage. Known gaps,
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
  Sigma's list-field "any element equals" semantics, `null` for an absent or
  null field, `|contains` and `|startswith` on string fields, OR-lists, the
  conditions `selection` and `selection and not <filter>`, plus `event_count`
  correlation; `temporal_ordered` correlations are routed to `correlation/`)
  it supports exactly the constructs these 26 rules use, not the full Sigma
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
A `temporal_ordered` correlation and its base rules print `ROUTED` and are
executed by `correlation/` (above).
