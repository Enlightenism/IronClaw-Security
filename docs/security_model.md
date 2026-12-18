# IronClaw-Security — Security Model

This document describes the architectural trust model, enforcement layers, and runtime boundaries that IronClaw-Security uses to protect agentic systems.

---

## Design Philosophy

IronClaw operates on a **fail-closed** principle: when in doubt, block. Blocked
artifacts may be isolated for evidence, but quarantine is an operational
workflow state rather than a release mechanism or verdict. Every action taken by an agent, tool, or
LLM is treated as untrusted until it passes inspection. Trust is earned at the
infrastructure level — not assumed at the prompt level.

Agent outputs enter a fresh isolated sandbox immediately through the IronClaw
front gate. The complete security scan and evaluation run while the output
remains isolated. No original output is released to the platform or user until
the sandbox verdict is `allow`.

The system is designed to answer one question at every decision point:

> "Is it safe to let this action proceed?"

---

## Trust Layers

IronClaw enforces security across four layers:

┌────────────────────────────────────────────────────┐
│ Layer 1 — Input Inspection │
│ Prompt injection, PII detection, pattern matching │
├────────────────────────────────────────────────────┤
│ Layer 2 — Policy Enforcement │
│ Rule evaluation, context-aware policy gates │
├────────────────────────────────────────────────────┤
│ Layer 3 — Tool Call Guarding │
│ Tool name allowlist, argument validation │
├────────────────────────────────────────────────────┤
│ Layer 4 — Runtime Boundaries │
│ Sandboxed execution, resource limits │
└────────────────────────────────────────────────────┘


Every scan passes through all applicable layers before a verdict is issued.

## External LlamaFirewall Enforcement Pipeline

LlamaFirewall is optional defense-in-depth, deployed as a private HTTP sidecar
for Docker Compose or as a separate private service on Render/private
infrastructure.

The enforcement pipeline is additive:

1. **Local Prompt Guard** — classifies prompt text locally; it remains active
   even when LlamaFirewall is disabled or unavailable.
2. **LlamaFirewall agent/code scanners** — private PromptGuard,
   AgentAlignmentCheck, and CodeShield findings add external risk and categories.
3. **Deterministic policy** — repository rules, action floors, tool/network/file
   guards, sanitizer, malware, and policy decisions remain authoritative.
4. **Sandbox isolation** — return output remains isolated until the complete
   sandbox and security stages allow release.

No external scanner supersedes fail-closed local results. A local block cannot
be downgraded by a safe external result. Enforce mode blocks unsafe,
unavailable, timeout, invalid-response, and unknown external outcomes.
Monitor mode records findings without overriding the existing verdict. Dry-run
mode performs no external network request.

---

## Verdict Pipeline

Each scan produces exactly one final verdict: `allow` or `block`. Pattern,
heuristic, policy, tool-validation, and data-leakage signals block at every
severity. When Prompt Guard is enabled, it must run successfully and return
`BENIGN`; a malicious result or classifier failure blocks. An allow is issued
only when all applicable checks complete without a match or error. A block has
a risk score at or above `RISK_THRESHOLD_BLOCK_MIN`.

Blocked artifacts may be isolated for evidence and incident handling. That
operational state does not create another verdict and never authorizes release.

---

## Prompt Injection Detection

IronClaw detects prompt injection at the input layer using:

- **Pattern matching** — known injection signatures (role override instructions, jailbreak templates, instruction injection via delimiter abuse)
- **Semantic analysis** — content that attempts to redefine the agent's context, persona, or operating boundaries
- **Nested instruction detection** — injected instructions embedded in retrieved documents, tool outputs, or user-supplied data

Detected injections receive a `block` verdict with `reason` set to the matched pattern identifier.

---

## Data Leakage Prevention

Outbound content (agent outputs, tool results) is scanned for:

- **PII** — names, emails, phone numbers, SSNs, addresses
- **Credentials** — API keys, tokens, passwords, private keys
- **Sensitive business data** — patterns defined in policy rules

Any detected leakage receives a `block` verdict, regardless of severity.

---

## Policy Enforcement

Policies are composable rule sets stored in Supabase and loaded at startup (with hot-reload support). Each policy contains:

- **Rules** — conditions (pattern, semantic, context, agent_id); any matched
  detection rule results in `block`
- **Scope** — global, per-agent, or per-session
- **Priority** — rules are evaluated in priority order; first match wins

The guard bundle (`GET /policy/guard-bundle`) is the compiled, versioned snapshot of all active rules. Clients may cache it for local pre-filtering before calling `/scan/`.

---

## Tool Call Guarding

When `context = tool_call`, IronClaw applies additional validation:

- **Tool allowlist** — only explicitly permitted tools may be invoked
- **Argument schema validation** — tool arguments are validated against defined schemas
- **Privilege escalation detection** — argument patterns that attempt to exceed declared tool scope are flagged
- **Blocked tool patterns** — tools that match suspicious high-risk patterns
  (e.g., shell execution, filesystem traversal) are blocked; allowlists do not
  override a detected signal

---

## Sandboxed Execution

Code execution and tool dispatch occur inside runtime boundaries:

- Process isolation — agent code runs in a restricted subprocess
- Resource limits — CPU time, memory, and I/O are capped
- Network policy — outbound connections are blocked by default unless explicitly allowed
- Filesystem scope — access is restricted to declared working directories

The return front gate uses the same isolation-first principle. Agent output
enters a fresh container sandbox before the security engine evaluates it. The
complete scan remains inside or immediately beside isolation; timeout,
malformed response, unavailable broker, missing model/policy, and scanner
failure all block release.

---

## Evidence and Incident Quarantine

Blocked items may be retained in quarantine as evidence or for incident
investigation. Quarantine is not a verdict and does not alter the sandbox
decision. Approval or review status is not a release mechanism; no blocked
output becomes releasable through an operator action.

---

## Audit Log

Every scan, verdict, policy decision, review action, and incident is written to the audit log in Supabase. Audit records are:

- **Immutable** — records are append-only; no update or delete is permitted
- **Timestamped** — all records carry server-side ISO 8601 timestamps
- **Correlated** — `scan_id`, `agent_id`, `session_id`, and `review_id` are propagated across records for full traceability

---

## Telemetry

IronClaw emits a real-time event stream via the `/telemetry/` endpoint. Events include:

- `scan.completed` — every scan result
- `verdict.block` — every blocked action
- `verdict.quarantine` — retained for historical and compatibility records; it
  is not a new verdict
- `review.approved` / `review.rejected` — review decisions
- `incident.created` — new incidents
- `policy.updated` — policy changes

Telemetry is designed for ingestion into observability pipelines (Datadog, Grafana, custom SIEM).

---

## Incident Management

Blocked scans that meet configured incident criteria are promoted to incidents.
Incident severity is independent of the final allow/block verdict and continues
to describe the detected signal and its impact.

Incidents remain open until explicitly resolved by a reviewer.

---

## Authentication

All API endpoints (except `/health`) require `X-API-Key` authentication. Keys are validated against the Supabase `api_keys` table. Key rotation does not require a server restart.