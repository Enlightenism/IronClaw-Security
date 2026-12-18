# Private LlamaFirewall Integration

LlamaFirewall is an optional private defense-in-depth sidecar for prompt,
agent-action, code, and combined scans.

The built-in local Prompt Guard, deterministic policy engine, tool/file/network
guards, sanitizer, malware checks, and sandbox isolation remain active. Core
operation does not require a third-party LLM or public model API.

## Architecture

```text
Agent input/output
  -> local Prompt Guard and deterministic policy
  -> private LlamaFirewall sidecar
  -> sandbox isolation
  -> final allow/block
```

Deploy the sidecar only on `ironclaw_net` or private/container network
infrastructure. Do not publish its port publicly.

## Configuration

```dotenv
LLAMAFIREWALL_ENABLED=true
LLAMAFIREWALL_MODE=enforce
LLAMAFIREWALL_REQUIRED=true
LLAMAFIREWALL_BASE_URL=http://llamafirewall:8080
LLAMAFIREWALL_TIMEOUT_MS=10000
LLAMAFIREWALL_MAX_KB=512
LLAMAFIREWALL_FAIL_CLOSED=true
LLAMAFIREWALL_SCANNERS=prompt_guard,agent_alignment,code_shield
LLAMAFIREWALL_API_KEY=<application-side-secret>
LLAMAFIREWALL_SIDECAR_API_KEY=<sidecar-secret>
```

Inject both secrets externally through Compose secrets/environment or Render
secret configuration. Never commit a real key.

## Private deployment

Docker Compose builds `llamafirewall_service/` and attaches it only to
`ironclaw_net`. The application reaches it by the private service name
`llamafirewall`, and the sidecar port is not published to the host.

For Render, deploy the sidecar as a separate private Docker web service if
private-service connectivity is available. Otherwise deploy it in private
infrastructure and set `LLAMAFIREWALL_BASE_URL` to the private HTTPS URL.

Model files may be bundled or mounted into `/models`. The sidecar loads them
locally and does not require a public third-party model endpoint.

## Endpoints

- `GET /health`
- `POST /scan/prompt`
- `POST /scan/agent`
- `POST /scan/code`
- `POST /scan/all`

All sidecar endpoints require `X-Internal-API-Key`. The application sends
`X-IronClaw-Request-ID` for audit correlation.

## Modes

- `enforce`: unsafe or failed external scans block.
- `monitor`: findings are recorded but do not override existing local verdicts.
- `dryrun`: no sidecar network request is made.

`LLAMAFIREWALL_REQUIRED=true` makes missing configuration or sidecar
unavailability startup-blocking in production. Optional mode starts normally but
health becomes degraded and actual scan failures fail closed.

## Audit fields

Audit and telemetry contain:

- final verdict
- risk score
- normalized categories
- service status
- latency
- trace/request ID

Raw prompts, code, URL credentials, API keys, and model internals are not
stored.

## Rollback

1. Set `LLAMAFIREWALL_ENABLED=false`.
2. Restart/redeploy the API.
3. Confirm local Prompt Guard and sandbox health remain ready.
4. Remove or isolate the sidecar only after the API is rolled back.

If a temporarily unavailable sidecar must remain enabled, use `monitor` or
`dryrun` only with the documented operational risk accepted. Enforce remains the
default fail-closed mode.
