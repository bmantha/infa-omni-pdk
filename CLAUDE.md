# infa-omni-pdk

Monorepo of MuleSoft Flex Gateway PDK policies. Each folder is a self-contained Rust/wasm32-wasip1
crate -- run `make`/`cargo` from inside the folder, not the repo root. This file is only the
orientation layer; `dq-gate-policy/CLAUDE.md` / `AGENTS.md` hold the full engineering detail.

- **`dq-gate-policy`** -- gates MCP tool calls / A2A message-send on a CDGC asset's `dataQuality`
  rollup score (`scoreAggregation: min|average`, warn/block thresholds). The reference
  implementation: fail-closed-by-default posture, A2A v0.3/v1.0 (JSON-RPC + REST), `PolicyViolations`
  telemetry, a 10s budget on the inline CDGC refresh chain, gossip-distributed caching, and
  `discloseScoreDetails`.
- **`data-classification-policy`** -- gates the same traffic on the worst-case CDGC
  `core.sensitivity` (LOW=1/MEDIUM=2/HIGH=3) across a list of governed column ids vs.
  `maxAllowedClassification`. Structurally mirrors `dq-gate-policy` (same DataStorage cache/lock
  split, CAS writes, latency budget, request classification, rejection shapes); the CDGC side is a
  two-hop batched read (column -> linked classifications -> their sensitivity, chunks of 5).
- **`freshness-gate-policy`** -- gates the same traffic on one CDGC `RuleInstance`'s own
  `selfAttributes.value` (a freshness/SLA score), not an asset rollup: CDGC only populates the
  `dataQuality` rollup for Informatica-automated (`infa-producer.dq`) RuleInstances, so a
  manually asserted / externally computed score has to be read off the RuleInstance directly.
  Cloned from `dq-gate-policy` and back-ported its hardening (Clock injection, latency budget, A2A).
  See `freshness-gate-policy/CLAUDE.md` for the CDGC object model and Publish-API mechanics.
- **`data-classification-policy` 1.1.0** adds `aboveCeilingAction: ALLOW_IF_DAM_COVERED`
  (`src/dam.rs`): above the ceiling, allow only if every above-ceiling classification is masked by
  an enabled, Published, in-effect DAM policy with a matching `enforcementMethod` (default
  PUSHDOWN). No identity, no response rewriting -- masking is the source's job. Cache/lock keys
  moved to `-v2-` because the cached record gained fields (bincode can't read old entries).
- **`classification-dam-gate-policy`** (reference / fallback, NOT published) -- cloned from `data-classification-policy`, adds CDGC
  Data Access Management. Refreshes one snapshot (column classifications + DAM precedence tiers,
  data protections, de-identification policies), evaluates DAM rule conditions per request
  against the caller's groups / usage context (headers that a trusted upstream policy MUST set),
  then de-identifies the response body at the gateway (JSON, JSON nested in MCP text content,
  SSE frames). Blocks only if a field left unmasked (DAM RETAIN or, in BLOCK mode, no matching
  rule) exceeds `maxAllowedClassification`. Gotcha: Flex DataStorage is bincode-encoded and can't
  round-trip `serde_json::Value`, so the snapshot is stored as a JSON string (pdk-unit doesn't
  reproduce this; `tests/requests.rs` does).

## Block error codes are disjoint on purpose

Each gate owns its own JSON-RPC codes so a client keying off the code alone can tell which gate
fired when several are stacked on one route: dq-gate `-32008` (MCP) / `-32010` (A2A),
data-classification `-32011` (MCP) / `-32012` (A2A), freshness `-32013` (MCP) / `-32014`
(A2A), classification-dam `-32015` (MCP) / `-32016` (A2A). A2A reserves `-32001..=-32009` for its own errors, so A2A codes stay above that range. The A2A REST binding always uses HTTP 403 +
`google.rpc.Status`, with a per-gate `ErrorInfo.domain`/`reason`.

## Shared CDGC mechanics

1. `POST https://<pod>.informaticacloud.com/identity-service/api/v1/Login` `{"username","password"}`
   -> `sessionId`, `orgId`.
2. `GET .../identity-service/api/v1/jwt/Token?client_id=idmc_api&nonce=<value>` with
   `cookie: USER_SESSION=<sessionId>` + `IDS-SESSION-ID: <sessionId>` -> `jwt_token` (~25-30 min;
   all three gates re-authenticate on every cache-miss refresh, no token reuse).
3. Content calls: `Authorization: Bearer <jwt>`, `X-INFA-ORG-ID: <orgId>` against the CDGC API host
   (configure `cdgcBaseApiUrl` explicitly -- it is not reliably returned by Login).

## Credentials

This repo is public. Never commit CDGC credentials or real org ids: the playground `api.yaml` files
point at the local mock containers with dummy creds. For live testing, put real values in a local,
uncommitted copy or environment variables, and keep `registration.yaml` / `.env` out of git (both
are gitignored per policy). `cdgcOrgUsername` and `cdgcOrgPassword` are `security:sensitive` in
every definition.
