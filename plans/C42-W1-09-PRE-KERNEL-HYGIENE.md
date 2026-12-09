# C42-W1-09: pre-kernel hygiene (one method table, one per-exchange OperationStamp, typed composite CWE)

- Date: 2026-12-09
- Scope: `src/server/core/http/method-semantics.ts` (now kernel-resident through the call graph), new
  `src/server/protocol/operation-stamp.ts`, `HostFactLog.recordExchange`, the kernel copies of the read-method table,
  host read-method copies, and the composite RPC claim CWE label.
- Framing: defensive verification-kernel QA. `rsc-flight-projection.ts` and `xml-response-projection.ts` are untouched.
  The 2xx error-envelope vetoes in `codecs/rest.ts` are unchanged.

## Audit IDs

| ID | Surface | Defect | Guard |
|----|---------|--------|-------|
| C42-W1-09-01 | Read-method tables (kernel: `oracle-invariants.ts`, `wire-leaves.ts`, `floor/recipe-verdicts.ts`, `oracles/{flow-canary,tenancy-visibility,effect-typing,header-contract}.ts`, `proof-kernel/publicness.ts`, `codecs/rest.ts`; plus about 20 host copies) | About 30 hand-typed `READ_METHODS` / `SAFE_METHODS` / regex copies used different case rules and could drift apart. | `core/http/method-semantics.ts` is the one table: `isReplaySafeReadMethod` (GET/HEAD/OPTIONS), `isBodilessReadMethod` (GET/HEAD), `isSafeMethod` (+TRACE/QUERY), `isStateChangingMethod`. TRACE and QUERY are safe, but they are never a readback premise. Pinned by a static guard in `tests/operation-stamp-method-semantics.test.ts`. `identity-binding.ts` keeps its GET/HEAD/POST "read-carrier" set because it has different semantics (POST carries protocol reads). |
| C42-W1-09-02 | Per-exchange operation semantics | Verifiers re-ran `decodeProtocolRequest` (`decodeFact`) or a private verb table for every consumer of a `HostExchangeFact`. | `HostFactLog.recordExchange` stamps a frozen `OperationStamp` once (`safeRead`, `transport`, `operationKey`, `isReadOperation`). The host derives it from the kernel request plane, and a caller-supplied `operation` is ignored. Readers: `causal-proof-compiler.ts`, `choreograph-readback.ts`, `verify-auto-choreograph.ts`, `probe-operation-key.ts`, `script-proof-adjudication.ts`, `v11-claim-adjudicator.ts`. The stamp is not part of the signed host-entry projection, so signatures do not change. |
| C42-W1-09-03 | Composite RPC claim `cwe` (`verify-rpc-transcript.ts`) | A `CWE-\d+` regex scraped the CWE from prose (`terminalImpact.summary` / `claimedImpact`) as well as from typed fields. | The CWE now comes only from typed fields: `normalizeOracleCwe(cwe)`, or else the exact-label `canonicalCweForOracle` of the typed terminal vulnClass. This is a reporting label, never a verification input. |
| C42-W1-09-04 | Rejecting FP pin | n/a | `tests/parity/corpus/c42-w1-09-multitenant-wrapper-query-read-fp.json`: a cross-tenant QUERY probe gets a 2xx multi-tenant wrapper that holds only the prober's own row plus an error member. The case is rejected (`claims/boundary+impact`). |

## Behavioural notes for the reviewer

- Normalization: every predicate does `trim().toUpperCase()`. Kernel callers that used exact-case membership
  (`wire-leaves`, `header-contract`, `recipe-verdicts`) only see methods that are already canonical. Wire exchanges are
  validated by `METHOD_TOKEN_RE` (`^[A-Z]{3,10}$`), and `HostFactLog` / Operation IR upper-case methods at intake. So no
  verdict input changes for a recordable exchange.
- `flow-canary.ts` keeps its zero-protocol and zero-parser import closure. Its static guard now allows exactly the
  zero-import `method-semantics.ts` leaf and checks that the leaf has no imports.

## Residuals (handed back as follow-up streams)

- Script-proof prose CWE (`verify/script/verify-runner.ts` `declaredCwe`): this scrape feeds `claimedImpact`, which
  selects the injection / markup / authorization impact gates in `evaluateClaims`. Deleting it before the worker SDK
  `result({ vulnClass })` field is required would weaken a confirmation premise. That makes it a cross-layer change
  (worker SDK, `parseVerifyScriptResult`, prompts, `tests/sys-contract-canary.test.ts`), so it gets its own stream.
- The `classifyImpactDescriptor` free-text fallback (including the CWE-352 / CWE-915 tokens in `CSRF_RE` /
  `MASS_ASSIGN_RE`) is retired by the same stream.
- Structural readback `stateDigest` terminal witness (`kernel/invariants/state-witness.ts` +
  `verify/leads/rejection-tap.ts`) is a separate kernel feature with its own TP/FP pins.
- `OperationStamp` does not copy `wireCredentialProvenance`. It is already one frozen field on the same fact.
