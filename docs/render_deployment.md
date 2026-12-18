# Render Deployment

The scanner runs in-process inside the Render Web Service. It does not use
Docker, a second hosting provider, HTTP broker URLs, or broker tokens.

## API Service

Use the repository's `render.yaml` blueprint. No sandbox broker URL or token
is required.

The existing Render service must use Docker runtime. The Docker image pins
Python 3.12 through `python:3.12-slim`; remove stale dashboard
`PYTHON_VERSION=3.12.x` settings and do not use a wildcard Python version.

The API remains production-fail-closed:

- Missing scanner rules, Prompt Guard model, or policy snapshot blocks startup.
- Scan deadlines, worker failures, queue overflow, and malformed responses cannot become an output allow.

## Optional private LlamaFirewall sidecar

LlamaFirewall is optional defense-in-depth and is disabled by default. The built-in
local Prompt Guard remains active independently and is not replaced by the
sidecar.

If Render private-service connectivity is available in the account, deploy
`llamafirewall_service/` as a separate private Docker web service. Configure the
API service with:

```dotenv
LLAMAFIREWALL_ENABLED=true
LLAMAFIREWALL_MODE=enforce
LLAMAFIREWALL_REQUIRED=true
LLAMAFIREWALL_BASE_URL=https://<private-sidecar-host>
LLAMAFIREWALL_TIMEOUT_MS=10000
LLAMAFIREWALL_MAX_KB=512
LLAMAFIREWALL_FAIL_CLOSED=true
LLAMAFIREWALL_SCANNERS=prompt_guard,agent_alignment,code_shield
```

Inject `LLAMAFIREWALL_API_KEY` and
`LLAMAFIREWALL_SIDECAR_API_KEY` through Render secret or environment
configuration. Never put a real credential in `render.yaml` or source control.

If Render private sidecars are unavailable, keep LlamaFirewall disabled or deploy
it on private infrastructure reachable only through a private HTTPS service URL.
In required mode, an unavailable sidecar blocks startup in production and actual
scan failures fail closed. Monitor mode records findings without overriding the
core verdict.
