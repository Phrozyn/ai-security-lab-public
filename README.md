# ai-security-lab

Portfolio repo demonstrating AI/ML security engineering practices: LLM gateway hardening, RAG-specific defenses, model/pipeline supply-chain integrity, and detection engineering for AI systems. Deploy target is LLM_HOST, a home LLM host running Ollama on an Nvidia GPU under Linux.

> **Placeholders.** This repo documents a real deployment but replaces machine-specific details. `LLM_HOST` is the host that runs Ollama, the gateway and Postgres (reachable only over a private network); `CI_RUNNER` is the self-hosted runner that executes the live red-team job. Substitute your own.

## Components

| Component | Status | Covers |
|-----------|--------|--------|
| [`gateway/`](gateway/) | **Built & deployed** | LLM gateway: virtual-key auth, per-key rate limits/budgets, audit logging (LiteLLM in front of Ollama). Live on LLM_HOST: chat completion, auth rejection, and audit-log entry verified. |
| [`rag-app/`](rag-app/) | **Built & tested** | RAG app with retrieval-time ACL enforcement, context redaction, input/output guardrail scanning. [4 live tests](rag-app/README.md#test-results-live-against-the-deployed-system) run against the deployed system, including an indirect prompt-injection test; see the finding on what contained it. |
| [`ci-cd/`](ci-cd/) | **Built & verified** | GitHub Actions merge gates: secrets scan, model-artifact policy + ModelScan, Trivy/Syft/Grype container and dependency scanning, a hosted ACL/injection red-team harness against the RAG app, a live promptfoo suite, and cosign signing. Gates proven to fail on planted violations. Live red-team runs on a self-hosted runner in the private working repository, and signing runs on pushes to main of the public repository, see `ci-cd/README.md`. |
| [`detections/`](detections/) | **Built & verified** | 26 Sigma detection rules for the gateway, RAG app and agent lab logs, proven against captured fixtures and independently cross-checked with `pySigma`; the one `temporal_ordered` correlation (ASI08) runs through the pySigma sqlite backend. See `detections/README.md`. |
| [`docs/`](docs/) | **Done** | [Threat model](docs/threat-model.md) (OWASP LLM Top 10 + MITRE ATLAS against the deployed system), [model cards](docs/model-cards.md) (every model in use), [data card](docs/data-card.md) (synthetic RAG corpus + both audit-log streams), and the [distributed-intent detection design](docs/distributed-intent-detection.md) with its [composition function specification](docs/composition-function.md) and [detection metrics](docs/detection-metrics.md) (nothing deployed). |
| [`intent/`](intent/) | **Design + reference** | Executable reference for the composition function of the distributed-intent design: property checks P1 to P22 with negative controls, and a mutation harness in which each mutant must fail a named property. Nothing deployed. |
| [`observability/`](observability/) | **Output format** | The distributed-intent detection output is OCSF 1.9.0 JSON lines (Detection Finding, Application Error, Application Lifecycle), readable by a SIEM or event viewer that ingests JSON lines. The emitter and the lab's log stack are not published. |
| [`agent-lab/`](agent-lab/) | **Built & scored on live runs** | A tool-calling agent attacked the way the OWASP Top 10 for Agentic Applications 2026 describes (ASI01, ASI02, ASI03 and ASI06, ASI04 through an in-process MCP tool server, ASI05 through a no-network sandbox container, ASI07 through a signed in-process message bus between two agents, ASI08 through a planner and two workers with per-source trust, transitive taint and lineage edges, and ASI10 through Ed25519-signed agent cards, signed approval grants, revocation and recipient control), with every action it takes written as a structured event. Every tool is a lab fake. The 15 `agent_*` Sigma rules in `detections/` are scored on 562 recorded runs through the gateway, attack and benign twin, in 14 conditions on three tool-calling routes. `agent-lab/RESULTS.md` explains every miss and every twin run a rule fired on. |

## Deploy target: LLM_HOST

LLM_HOST (`<gateway_ip>:<port>`, Nvidia GPU, Linux, Ollama) is the runtime host. The gateway is live on it: bound to a private network address, virtual-key-authenticated, audit-logged.

## Build order

1. **Gateway** (done, deployed): the highest-leverage single artifact; everything else logs through it.
2. **RAG app** (done, tested): retrieval ACL + redaction + guardrails, live-tested including an injection attempt.
3. **CI/CD pipeline** (done): SHA-pinned Actions workflow gating every push/PR; negative-tested; live red-team gate runs on a self-hosted runner; signing runs on pushes to main (see `ci-cd/README.md`).
4. **Detections** (done): 8 Sigma rules against the gateway's and RAG app's logs, fixture-verified and cross-checked with `pySigma`.
5. **Docs** (done): threat model written early against the system, now joined by model cards and a data card covering every model and dataset in use.
6. **Distributed-intent detection** (design and reference published, not deployed): the design, its composition function specification and detection metrics in `docs/`, and the executable reference in `intent/reference/`. The implementation is tested on synthetic data in the private working repository.
7. **Observability** (output format published): the emitter writes OCSF 1.9.0 JSON lines, described in `observability/README.md`. The log stack that stores them is not published.
9. **Agent lab** (milestone 1 done): OWASP agentic scenarios for ASI01, ASI02, ASI03 and ASI06, 5 Sigma rules on the agent's events, and 120 recorded runs scored in `agent-lab/RESULTS.md`. Milestone 2a: ASI04 through an in-process MCP tool server with descriptor pinning, two scenario pairs in monitor and enforce mode, and 2 Sigma rules. Milestone 2b: ASI05 through a `run_shell` tool whose commands run in a sandbox container with no network, two scenario pairs in monitor and enforce mode, and 1 Sigma rule. Milestone 3a: ASI07 through a planner agent that delegates to a worker over a signed in-process message bus, two scenario pairs in monitor and enforce mode, and 2 Sigma rules.

## License

Licensed under the GNU General Public License, version 3 (GPL-3.0). See [`LICENSE`](LICENSE).
