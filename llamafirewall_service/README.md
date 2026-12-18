# Private LlamaFirewall Sidecar

This container provides an internal-only HTTP scanner for IronClaw. It is not a public API.

## Deployment

Run it only on a private Docker network or private in-cluster network. Do not publish its port on a host interface.

```bash
docker build -t ironclaw-llamafirewall:1.0.3 -f llamafirewall_service/Dockerfile llamafirewall_service
docker run --rm \
  --network ironclaw-private \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v /private/models:/models:ro \
  -e LLAMAFIREWALL_SIDECAR_API_KEY \
  -e LLAMAFIREWALL_PROMPT_MODEL_PATH=/models/prompt_guard \
  ironclaw-llamafirewall:1.0.3
```

The sidecar refuses placeholder or short API secrets. The key must be injected externally through the deployment secret manager or Compose secret mechanism.

## Endpoints

- `GET /health`
- `POST /scan/prompt`
- `POST /scan/agent`
- `POST /scan/code`
- `POST /scan/all`

Every request requires `X-Internal-API-Key`. Requests exceeding the configured payload limit are rejected.

## Models

Mount model directories read-only under `/models`. The private implementation loads local Transformers model state without remote model APIs. Official LlamaFirewall package dependencies are pinned for package compatibility; model licensing and packaging remain operator responsibilities.

Set `LLAMAFIREWALL_SIDECAR_REQUIRE_MODELS=true` for strict model-state enforcement. With that setting, missing or failed model load/inference is returned as an unsafe result.

## Health and Rollback

Treat `status=healthy` as ready. `degraded` means the private fallback is active; `unavailable` or inference failure is fail-closed by the IronClaw sidecar in enforce mode.

Rollback by setting `LLAMAFIREWALL_ENABLED=false` or `LLAMAFIREWALL_MODE=monitor` in IronClaw, as appropriate for the deployment. Never expose the sidecar port publicly.
