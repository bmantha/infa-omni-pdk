# IDMC Data Classification Gate

A MuleSoft Flex/Omni Gateway custom policy (Rust + PDK, `wasm32-wasip1`) that gates inbound **MCP**
tool-invocation and **A2A** message-send traffic on the CDGC **data classifications** of the columns
a route can return. It is the classification counterpart of [`dq-gate-policy`](../dq-gate-policy/)
and shares its runtime design.

## What it does

For every gated call, the policy resolves each column in `governedColumnIds` to its linked CDGC
classification(s), takes the **worst-case** `core.sensitivity` rank across the whole list
(LOW=1, MEDIUM=2, HIGH=3; an unclassified column counts as 0), and compares it to
`maxAllowedClassification`. Above the ceiling the **whole call is blocked** before it reaches the
upstream MCP server or A2A agent; there is no per-column redaction.

Gated: MCP `tools/call`, `resources/read`, `prompts/get`; A2A `message/send`, `message/stream`
(v0.3), `SendMessage`, `SendStreamingMessage` (v1.0), and the REST `...message:send` binding.
Everything else (handshakes, listings, task queries, non-POST) passes through ungated.

| Outcome | MCP | A2A JSON-RPC | A2A REST |
|---|---|---|---|
| Rank <= ceiling | Allowed (`x-classification-gate-status: ok`) | Allowed | Allowed |
| Rank > ceiling | HTTP 200 + JSON-RPC `-32011` | HTTP 200 + JSON-RPC `-32012` | HTTP 403 + `google.rpc.Status` |
| No result (cold start, unresolvable column id) | Blocked when `blockOnUnknownClassification: true` (default), else passed ungated with status `unknown` | same | same |

| Rank > ceiling, `aboveCeilingAction: ALLOW_IF_DAM_COVERED`, every above-ceiling classification DAM-covered | Allowed (`ok`) | Allowed | Allowed |
| Rank > ceiling, `ALLOW_IF_DAM_COVERED`, something not covered | `-32011` | `-32012` | HTTP 403, `ErrorInfo.reason` `CLASSIFICATION_NOT_DAM_COVERED` |

A PolicyViolation is reported on every block. With `discloseClassificationDetails: true` the block
message and the `x-classification-gate-rank` / `x-classification-gate-columns` headers carry the tier,
ceiling and offending ids; by default the client sees only a generic message and the coarse status.

## Allow above the ceiling when DAM governs it (`aboveCeilingAction`, 1.1.0)

`BLOCK` (default) is the behaviour above. `ALLOW_IF_DAM_COVERED` lets a call through when every
classification above the ceiling is masked by an active CDGC **Data Access Management** policy.
The masking itself is done by DAM's enforcement point, usually the data source via pushdown (for
example Snowflake masking policies). **This policy does not rewrite responses or evaluate who the
caller is.** It only checks that DAM governs the data before the call is allowed through.

A classification counts as covered when some DAM de-identification policy:

- is `enabled`, `Published` and in effect (`effectiveDate` / `endDate`, inclusive);
- uses one of `damEnforcementMethods` (default `PUSHDOWN`). Case and separators are ignored, so
  `ON_QUERY` matches `on-query`;
- matches `damPolicyIds` (id, external id or name), if set;
- has no asset scope. A scoped policy might not cover this table, so it is not counted;
- has an enabled rule with a field-level protection for that classification whose techniques
  never include `RETAIN_FUNCTION`. A protection id that does not resolve does not count.

Rule precedence and rule conditions are **not** evaluated. The check asks "is this classification
masked by DAM for someone?", not "what will this caller see?". If a rule retains values for some
group, that group sees real data at the source, which is DAM's decision.

| Property | Default | Notes |
|---|---|---|
| `aboveCeilingAction` | `BLOCK` | `BLOCK` or `ALLOW_IF_DAM_COVERED` |
| `damEnforcementMethods` | `PUSHDOWN` | Comma-separated. Add `ON_QUERY` only if an on-query enforcement point sits in this route's data path |
| `damPolicyIds` | all | Comma-separated DAM policy ids, external ids or names |

Notes:

- The service account needs **DAM read access**. DAM is read only when the worst-case rank is above
  the ceiling: `GET /data360/dam/api/v1/data-protections` and `.../data-deidentifications`, first
  page of 500 each (a truncated list is logged). Coverage is cached with the classifications.
- A DAM read failure fails the refresh, so `failOpenOnCdgcError` / `blockOnUnknownClassification`
  apply as for any CDGC error. A missing DAM answer never means allow.
- With `discloseClassificationDetails: true`, an allowed call carries
  `x-classification-gate-dam-covered` (the covered column names), and a block names only the
  uncovered columns.
- 1.1.0 changed the cache record format and moved to `-v2-` cache and lock keys, so 1.0.0 entries
  are ignored rather than misread.
- **Not verified against a live pushdown setup yet.** The response shapes were checked against a
  live org on 2026-11-01, but every policy there was `ON_QUERY`. The exact `PUSHDOWN` enum value,
  how scoped policies are represented, and whether pushdown has actually synced to the data source
  are not visible to, or checked by, this policy. Confirm them in CDGC before relying on this mode.

## Caching and CDGC calls

Results are cached in PDK `DataStorage` (per-replica, or gossip-replicated with `distributed: true`)
for `refreshIntervalSeconds` (default 24h). A stale entry is refreshed inline by one request at a
time (refresh lock, CAS writes). The cache key is the sorted, de-duplicated column list (plus the
DAM settings in `ALLOW_IF_DAM_COVERED` mode), so reordering `governedColumnIds` does not create a
separate entry. A refresh is Login -> JWT ->
batched column/classification reads (chunks of 5), each call clamped to `timeout` and to a ~10s
overall budget. If a refresh fails and a last-known-good result exists, `failOpenOnCdgcError: true`
keeps serving it.

## Build, test, run

```bash
make build            # definition + wasm
cargo test --lib      # unit tests
# Opt-in: parse real DAM list responses saved OUTSIDE the repo
DAM_LIVE_DIR=/tmp/dam-live cargo test --lib live_dam -- --ignored --nocapture
make test             # integration tests (Docker)
make run              # playground against the mock CDGC containers (playground/config/api.yaml)
```

The mock `cdgcapi` (see `playground/mocks/mock_server.py`) starts with VISIT_REASON unclassified, so
the default playground config is allowed at the MEDIUM ceiling. Linking it to the HIGH "Clinical
Visit Reason" classification with `PUT /classification` flips the same call to blocked once the 30s
cache lapses. `playground/demo.sh` walks through this transition against a live CDGC org.
