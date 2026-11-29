# IDMC Classification Gate with Data Access Management

A MuleSoft Flex/Omni Gateway custom policy (Rust + PDK, `wasm32-wasip1`) that enforces Informatica
CDGC **Data Access Management (DAM)** de-identification rules on **MCP** tool calls and **A2A**
message-send traffic, combined with a route-level **classification ceiling**.

It extends [`data-classification-policy`](../data-classification-policy/). That gate can only allow
or block a whole call. This one asks DAM how each classified field should be protected **for this
caller**, masks the response at the gateway to match, and blocks only when something would still
leave **unmasked** above the route's ceiling.

## Why a gateway needs to be DAM-aware

DAM's own enforcement points are query engines: Informatica pushdown, and partners such as Privacera
and Immuta. Agent traffic that reaches data through an MCP server or an A2A agent passes none of
them. Also, masking data upstream does not change its CDGC classification: a masked HIGH column is
still a HIGH column in the catalog. So a classification-only gate either over-blocks callers whose
data DAM would have de-identified, or has to trust that someone else masked the data. This policy
evaluates the same DAM rules and applies the protections itself.

## Decision, per governed field

For every gated call, each `field=columnId` pair in `governedFields` is resolved to its CDGC
classifications and their worst `core.sensitivity` (LOW=1, MEDIUM=2, HIGH=3). The policy then:

1. Finds the **first matching DAM rule**: precedence tier rank, then the tier's `policyOrdering`,
   then rule rank.
   A rule matches when its condition (and its policy's condition, if any) holds for the caller's
   groups and usage context, and it has a field-level protection for one of the field's
   classifications.
2. Decides how the field leaves the gateway:

   | Field | Leaves the gateway | Counts toward the ceiling? |
   |---|---|---|
   | Unclassified | as is | no |
   | DAM protection is a masking technique | **de-identified in the response** | no |
   | DAM protection has **any** `RETAIN` technique | raw (non-RETAIN techniques still apply) | **yes**, at the field's sensitivity |
   | No rule matches, `unmatchedClassifiedFieldAction: REDACT` (default) | nulled (DAM's default) | no |
   | No rule matches, `unmatchedClassifiedFieldAction: BLOCK` | raw | **yes** |

3. Blocks the call before it reaches upstream if any field counted toward the ceiling is above
   `maxAllowedClassification`. Otherwise it forwards the call and de-identifies the response.

The result is **least privilege: the route's ceiling intersected with the caller's DAM
entitlement**. A Regulatory Reporting user whom DAM lets see clinical text still can't pull it
through a route capped at MEDIUM. An Analytics user on the same route gets the record with that
text redacted.

### Techniques (gateway implementations)

| DAM technique | Applied as |
|---|---|
| `RETAIN_FUNCTION` | unchanged (but counts toward the ceiling) |
| `REDACT_WITH_NULL_FUNCTION` | `null` |
| `CONSTANT_TEXT_VALUE_FUNCTION`, `CONSTANT_VALUE_FUNCTION` (undocumented, seen live) | the configured constant |
| `HASH_FUNCTION` | SHA-256 hex of seed + value |
| `TOKENISE_FUNCTION`, `NUMERIC_TOKENISE_FUNCTION`, `SUBSTITUTE_FUNCTION` | deterministic, format-preserving token (seeded by `tokenizationSeed`), so agents can still join on it |
| `TRUNCATE_FUNCTION` | keep the first or last N characters |
| `GENERALIZE_DATE_FUNCTION` | truncate the date to year or month |
| anything unrecognized | `null` (fail closed) |

When a protection has several techniques, the one whose `appliesToDataType` matches the value
(DATE, STRING, INTEGER, ...) is used, falling back to `UNKNOWN` and then to the first technique.

### Response masking

Governed field names are matched case-insensitively anywhere in the JSON response, including JSON
nested inside strings (MCP `content[].text`) and in `text/event-stream` `data:` frames
(Streamable HTTP). If masking is required but a 2xx body can't be parsed, the response is replaced
with a block (`failClosedOnUnmaskableResponse`, on by default).

## Caller identity: who sets the headers

DAM conditions are evaluated against `x-dam-user-groups` (comma-separated) and
`x-dam-usage-context`. Both header names are configurable. **These headers must be set by a trusted
policy earlier in the chain**, for example JWT validation that maps IdP group and purpose claims to
headers and strips any client-supplied values. If a client can set its own groups, it can grant
itself DAM entitlements.

In a live org, rule conditions reference **IDMC ids, not names**. Groups are
`{"__type":"group_identifier","type":"IDMC","id":"bS6Bzx..."}` and usage contexts are usage-context
asset UUIDs. The upstream policy must therefore emit those ids, for example from a claim-to-id map.

## Configuration

| Property | Default | Notes |
|---|---|---|
| `cdgcLoginUrl`, `cdgcBaseApiUrl`, `cdgcOrgUsername`, `cdgcOrgPassword` | required | The service account needs CDGC read and DAM read access |
| `governedSource` | none | **Discovery:** catalog source id (prefix of `core.location`). The gate finds every *classified* column in it, so classifying a column is all it takes to protect it |
| `governedObjects` | all | Discovery: comma-separated objects/tables to narrow to, e.g. `Account,Contact` |
| `fieldAliases` | none | Discovery: `columnName=responseField,...` when the response key differs from the catalog name; collisions resolve to the strictest classification |
| `governedFields` | none | `responseField=columnAssetId,...`. Required if `governedSource` is unset; otherwise an override that wins for its field. Unlike discovery, these may be unclassified (see `unclassifiedFieldAction`) |
| `maxAllowedClassification` | `MEDIUM` | LOW / MEDIUM / HIGH ceiling for data that leaves unmasked |
| `callerGroupsHeader` / `usageContextHeader` | `x-dam-user-groups` / `x-dam-usage-context` | |
| `callerGroupsClaim` | none | Verified-identity mode: read the caller's groups from this claim (array or comma-separated string; dotted paths such as `realm_access.roles` work) in the `Authorization: Bearer` JWT, and **ignore `callerGroupsHeader`**. No/malformed token or claim means no groups (anonymous, so DAM redacts). The token is decoded, **not verified**: put a JWT validation policy (JWKS signature, `iss`, `aud`, `exp`) before this one. Group values are compared as exact strings with the values in the DAM rule's *User Group* condition (IDMC group id, or a custom value such as an IdP group name; case-sensitive) |
| `damPolicyIds` | all | Comma-separated DAM policy ids or names to evaluate |
| `unmatchedClassifiedFieldAction` | `REDACT` | `REDACT` (DAM default) or `BLOCK` |
| `tokenizationSeed` | empty | Sensitive. Set it per environment so tokens can't be reproduced elsewhere |
| `refreshIntervalSeconds` | `3600` | Classifications and DAM rules are refreshed together |
| `failOpenOnCdgcError` | `true` | Serve the last-known-good snapshot if a refresh fails |
| `unclassifiedFieldAction` | `REDACT` | A governed field with no classification is redacted with null (`ALLOW` passes it through) |
| `maxStaleSeconds` | `86400` | Max age of a last-known-good snapshot served after a failed refresh; older counts as unknown (`blockOnUnknown` applies) |
| `blockOnUnknown` | `true` | No snapshot at all (cold start + IDMC down) → block |
| `failClosedOnUnmaskableResponse` | `true` | See *Response masking* |
| `discloseClassificationDetails` | `false` | Adds `x-classification-gate-rank` and `x-dam-protections` headers and detailed block messages |
| `distributed`, `timeout` | | Same as the sibling gates |

### Discovery limits

Discovery asks CDGC for assets related to a data classification, so it only ever sees
**classified** columns. A new column nobody has classified is not governed until someone
classifies it (or lists it in `governedFields`). The decision log line records, per field, the
classification and the outcome (`field[HIGH]=REDACT_WITH_NULL(rule name)`); it is never sent to
the client.

## Outcomes

| Outcome | MCP | A2A JSON-RPC | A2A REST | `x-classification-gate-status` |
|---|---|---|---|---|
| Nothing to mask | pass | pass | pass | `ok` |
| Masked per DAM | pass, body rewritten | pass, body rewritten | pass, body rewritten | `deidentified` |
| Unmasked data above the ceiling, no snapshot, or unmaskable body | `-32015` | `-32016` | HTTP 403, `ErrorInfo.domain` `classification-dam-gate.mulesoft.com` | `blocked` |

## Playground demo

```bash
make build && make run        # or: build, then ./playground/demo.sh starts the stack itself
./playground/demo.sh          # three callers, one route, then a live DAM rule edit
./playground/demo.sh --cleanup
```

The playground route has a MEDIUM ceiling. The mock MCP server always returns the raw patient
record.

- **Gina** (Analytics, Marketing Analytics) gets a de-identified record: patient id tokenized, name
  reduced to its initial, visit reason nulled.
- **Bob** (Regulatory Reporting) is retained by DAM but blocked with `-32015`, because raw HIGH data
  exceeds the route's ceiling.
- **An anonymous caller** gets DAM's default redaction.
- **A steward changes** the Analytics rule to retain the visit reason. After the 30-second refresh,
  Gina's same call is blocked. Nothing is redeployed.

## Live demo: Salesforce Health Cloud over its hosted MCP server

The same policy has been run in front of Salesforce's hosted `sobject-all` MCP server (a Flex
Gateway route with OAuth credential injection to the org, then this gate), with the DAM rules read
from a real CDGC org. Identity is real: Keycloak issues a JWT, the Flex **JWT Validation** policy
verifies it (JWKS signature, `exp`, `aud`), and this gate reads the caller's groups from the token
(`callerGroupsClaim`). `playground/demo-live.sh` runs one SOQL query as each persona:

| Caller | Result |
|---|---|
| No token | rejected at the gateway (`400 JWT Token is required`) |
| Analyst (token has no IDMC group) | no rule matches, so DAM's default redaction nulls every governed field |
| Regulator (token carries the exempt IDMC group id) | DAM retains everything, so real values come through (`x-classification-gate-status: ok`) |
| Analyst plus a forged `x-dam-user-groups` header | still redacted: in claim mode the header is never read |

**Agent scene.** `playground/claude-agent-scene.sh gina|bob` runs a real Claude Code session against the
same route, with that persona's JWT sent as a static `Authorization` header. The agent gets the same
question and the same tool; Gina's answer comes back with every governed field empty, Bob's with the
real record. The agent has no idea masking happened (it guesses at field-level security), which is the
point: enforcement is not something an agent can be trusted to do for itself. The prompt names the
exact SOQL fields, otherwise the agent spends its turns reading the 458K-character Account schema.
Tokens are short-lived, so run it right after it is minted.

Policy order on the route matters: **JWT Validation (1), this gate (2), outbound OAuth credential
injection (3)**. Injection must run last, otherwise it replaces the caller's `Authorization` header
with the Salesforce token before the gate can read the caller's claims.

How the IdP maps to CDAM: an on-query DAM rule's *User Group* only accepts a **real IDMC group id**
(`DAM-007: User group with ID [x] does not exist` for a free-text name). So the IdP carries the
mapping: each Keycloak group has an `idmc_group_id` attribute that a protocol mapper emits as the
`idmc_groups` claim, and the gate runs with `callerGroupsClaim: idmc_groups`. A Keycloak group with
no IDMC counterpart simply contributes nothing.

Notes from running it for real:

- The hosted server only accepts **JWT access tokens** (enable "Issue JWT-based access tokens for
  named users" on the External Client App); opaque tokens get `401 Invalid token`.
- A result carries the records twice, in `content[0].text` and in `structuredContent`; both are
  de-identified. Salesforce's `attributes` block and `totalSize` are left alone.
- The route ceiling decides what happens to a retained field. At `maxAllowedClassification: MEDIUM`
  the exempt caller is blocked (`-32015`) because the retained SSN is HIGH; at `HIGH` DAM is the
  authority and the ceiling only backstops unmatched fields.
- Editing the DAM rule in CDGC (for example adding a classification to the rule's field locators) takes
  effect on the next refresh (`refreshIntervalSeconds`) with no gateway redeploy.
- The gate decodes the token payload without verifying it. That is safe only behind the JWT
  Validation policy; never expose a route that sets `callerGroupsClaim` without one.
- JWT Validation API quirk: the policy schema requires `textKey` even for JWKS, and accepts only the
  literal `your-(256|384|512)-bit-secret`.

## Known limitations

- **The DAM list-response envelope is undocumented.** It was verified against a live org on
  2026-11-01 as `{items, offset, limit, totalCount}`. The parser also accepts a bare array or other
  common envelope keys. `playground/probe-dam-api.sh` re-checks an org and prints structure only.
- **Only the first page (500) is read** of each DAM list.
- **Cell-level protections and the asset scope (`queries`) of DAM policies are not evaluated.**
  Rules are matched by field-level classification locators only. `governedFields` defines which
  columns the route can return.
- **Conditions support** `and` / `or` / `not` / `isAnyOf` / `isNotAnyOf` / `equals` / `isNull` /
  `isNotNull` over `context::principal.groups` and `context::request.usage`. Unknown operators or
  paths never match, so they fall to the next rule or to the unmatched action.
- **Technique outputs are gateway approximations** of DAM's semantics, and not byte-identical to
  pushdown. For example, tokens won't match those produced by a database-side tokenization.
- Response masking buffers the whole body, so very large or long-lived streams are held until they
  complete.

## Tests

```bash
cargo test --lib                       # 45 unit tests: DAM parsing/matching, techniques, masking, policy end to end (pdk-unit)
make test                              # + 5 integration tests on a real Flex Gateway (Docker)
# Opt-in: parse real DAM responses saved OUTSIDE the repo (e.g. by adapting probe-dam-api.sh)
DAM_LIVE_DIR=/tmp/dam-live cargo test --lib live_dam -- --ignored --nocapture
```

On Docker Desktop with a non-default socket, run
`DOCKER_HOST=$(docker context inspect --format '{{.Endpoints.docker.Host}}') make test`.
