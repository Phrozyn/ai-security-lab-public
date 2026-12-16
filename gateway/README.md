# gateway

LLM gateway fronting Ollama with [LiteLLM](https://github.com/BerriAI/litellm) as the proxy. Implements:

- **Auth**: per-caller virtual keys (Postgres-backed), never the raw Ollama endpoint or the master key.
- **Quotas**: per-key rate limits (`rpm_limit`/`tpm_limit`) and budgets (`max_budget`) enforced by LiteLLM.
- **Audit logging**: every request logged to `LiteLLM_SpendLogs` in Postgres, keyed by virtual key; structured JSON logs for the underlying process.

## Setup (local dry-run, no LLM_HOST needed)

Requires Docker + Docker Compose. Not installed on this dev machine by design; the stack only ever runs on LLM_HOST. This section is for whoever runs it there (or you, once LLM_HOST is up).

```bash
cp .env.example .env
# Edit .env: generate new values for LITELLM_MASTER_KEY, LITELLM_SALT_KEY, POSTGRES_PASSWORD,
# GATEWAY_DB_PASSWORD
#   openssl rand -hex 32   (run twice, once per key)
#   openssl rand -hex 24   (database passwords)
# The litellm container receives only the variables docker-compose.yml lists (the two LiteLLM
# keys, OLLAMA_BASE_URL and the gateway_app credentials in DATABASE_URL), not POSTGRES_USER or
# POSTGRES_PASSWORD. A new variable needed by LiteLLM must be added to that list.

# Postgres first, then the role LiteLLM connects as (psql 15+ runs inside the container):
docker compose up -d postgres
set -a; . ./.env; set +a
docker compose exec -T -e GATEWAY_DB_PASSWORD postgres \
  sh -c 'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -f -' < sql/gateway-role.sql

docker compose up -d
docker compose logs -f litellm   # confirm it comes up healthy
curl http://127.0.0.1:4000/health/liveliness
```

## Create a virtual key

```bash
export LITELLM_MASTER_KEY=<the value from your .env>
./scripts/create-key.sh "some-caller-name"
```

This issues a key with a 30 requests/min, 20k tokens/min rate limit and a $5/30-day budget (nominal, see `input_cost_per_token`/`output_cost_per_token` in `litellm_config.yaml`, since Ollama models have no per-token cost). Adjust the limits in `scripts/create-key.sh` per caller as needed.

Call the gateway with the issued key exactly like the OpenAI API:

```bash
curl http://127.0.0.1:4000/v1/chat/completions \
  -H "Authorization: Bearer <virtual-key>" \
  -H "Content-Type: application/json" \
  -d '{"model": "local-gemma", "messages": [{"role": "user", "content": "hello"}]}'
```

## Deploy to LLM_HOST

```bash
scp docker-compose.yml litellm_config.yaml .env.example scripts/create-key.sh LLM_HOST:~/ai-security-lab-gateway/
ssh LLM_HOST "cd ~/ai-security-lab-gateway && cp .env.example .env"
# then edit .env on LLM_HOST directly with generated secrets before starting
ssh LLM_HOST "cd ~/ai-security-lab-gateway && docker compose up -d"
```

> **Bind address (2026-10-06):** `LITELLM_BIND_ADDR` and `OLLAMA_BASE_URL` in `.env` now point at LLM_HOST's Tailscale address, not loopback, so the CI runner can reach the gateway; the healthcheck follows `LITELLM_BIND_ADDR`. The loopback examples in this file apply only if you set them back.

**CA trust (2026-10-21):** litellm trusts the host CA bundle, not the certifi bundles in the image. The compose file mounts `TRUST_BUNDLE` (default `/etc/ssl/certs/ca-certificates.crt`, the Debian and Ubuntu path) over both certifi bundles and at `/etc/ssl/trust/ca-certificates.crt`, and sets `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` to the latter. certifi before 2026.10.19 trusts emSign ECC Root CA - G3, whose intermediates have compromised keys (GHSA-6q48-6c7w-9gw2). On a host with another bundle path, set `TRUST_BUNDLE` in `.env`. Since 2026-10-25 the pinned image is litellm 1.106.4, which ships certifi 2026.10.19 in both venvs and no G3 in its system bundle; the mounts stay in place.

**Why `network_mode: host` on the litellm service:** Ollama listens on the host itself (`127.0.0.1:11434` by default, or the host's private network address as set in `.env`, see the note above). A container on Docker's default bridge network reaches the host through a gateway IP that is *not* the host's own loopback, so it would get connection-refused talking to a loopback-only service. Host networking puts litellm in the host's own network namespace instead, so `127.0.0.1` inside the container is the host's loopback. Postgres stays on the isolated bridge network and publishes its port to `127.0.0.1:5432` only, so litellm (host-networked) can still reach it over loopback without bridge DNS.

## Known gaps / TODOs for a reviewer

- **Ollama itself has no authentication.** Callers who can reach it can bypass this gateway entirely, so its access control is its bind address plus network ACLs. In the current deployment it listens on a private network address only, and Tailscale ACLs limit which nodes can reach it. If it listened on `0.0.0.0:11434`, any caller on the network could bypass the gateway; fixing that is a host-firewall/Ollama-config change outside this repo's scope.
- **`litellm --host` flag.** The command relies on LiteLLM's proxy CLI accepting `--host` to bind to a chosen address (loopback by default) under host networking. This is a documented uvicorn-style option in LiteLLM's proxy CLI as of this writing, but wasn't independently re-verified against the exact `main-stable` image tag. Confirm the gateway only listens on the address set in `LITELLM_BIND_ADDR` (not `0.0.0.0:4000`) on first deploy: `ss -tlnp | grep 4000` on LLM_HOST.
- **Budget enforcement uses nominal internal pricing**, since Ollama has no token cost. If per-token cost tracking ever matters (e.g. mixing in a paid model route), revisit `input_cost_per_token`/`output_cost_per_token`.
- **Six model routes** (`local-gemma`, `local-gemma-e4b`, `local-qwen`, `local-qwen-tools`, `local-deepseek`, `local-gpt-oss`) match what's on LLM_HOST. Keys made by `scripts/create-key.sh` before 2026-11-05 list only `local-gemma` and `local-qwen`; update a key's `models` with `/key/update` to reach the newer routes.
- **Tool calling.** The `ollama/` routes emulate tool calling: LiteLLM sets Ollama's `format` to `json`, writes the tool list into the prompt and drops `tool_choice`, and a JSON reply with `name` and `arguments` becomes a tool call. A model on these routes nearly always replies with a tool call while tools are attached: in the agent lab's `m1-emulated` condition, 57 of 60 runs ended at the step cap and 3 ended on a reply with no tool call and empty content. `local-qwen-tools` sends the same model through `ollama_chat/` (Ollama's `/api/chat`), which carries tool calls natively. `local-gpt-oss` (`gpt-oss:20b`) also uses `ollama_chat/`. `scripts/create-key.sh` lists neither; the two agent-lab keys list both.
- **Docker/Compose was not available to test locally** on this dev machine (by design, see repo root README). All validation before first deploy was YAML-syntax checking, not a `docker compose config`/`up` run.
