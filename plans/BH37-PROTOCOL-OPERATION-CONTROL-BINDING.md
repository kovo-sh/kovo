# BH37 bug hunt: controls and readbacks bind to the decoded protocol operation (audit ID ledger)

- BH-ID: `BH37-PROTOCOL-OPERATION-CONTROL-BINDING`
- Date: 2026-12-10
- Scope: confirmation-kernel control binding on single-endpoint transports (GraphQL, tRPC, JSON-RPC, Next.js server
  actions): `v8-oracle-families.ts` `opMismatch`, `composite-terminal.ts` `matchesBoundTerminalControl`, and the
  GraphQL codec `protocol/codecs/graphql.ts` `opIdOf`.
- Failure class: `control-not-bound-to-operation`. On a shared path (`POST /graphql`), the path is not the operation.
  A control or a denied-before witness must agree with the exchange it binds on the decoded operation. Every site now
  goes through the existing kernel primitive `protocolOperationsAgree` (`kernel/invariants/victim-setup-idor.ts`),
  the same check `composite-receipt.ts` already applies to terminal controls.
- Framing: defensive verification-kernel QA (`0` FP on clean twins).

## Audit IDs

| ID                                                                                                 | Kernel surface                                                | Defect (false positive)                                                                                                                                                                                                                                                                                                                   | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/server/v8-oracle-families.ts:opMismatch:control-not-bound-to-operation`                       | `opMismatch` (`evaluateAccessDifferential` `bindRoute`, wire) | `opMismatch` only ran for typed (non-HTTP) denials. Its only `bindRoute` caller, `evaluateCryptographicScopeReplay`, accepts only HTTP 401/403 controls, so the op binding never applied: a 403 on `POST /graphql` op `adminAudit` witnessed a 200 replay of op `exportDownload`.                                                         | `opMismatch` is now `!protocolOperationsAgree(decoded(control), decoded(variant))` for every control status. REST stays bound by `routeMismatch`, and multiplexed transports must share the canonical operation key. The wire-framing caller keeps its denied-control gate, which now also covers HTTP denials. Pins: `tests/crypto-scope-replay-graphql-op-binding.test.ts` (rejects on a different op, confirms on the same op).                                                                                         |
| `src/server/composite-terminal.ts:hasHostVerifiedMixedDualReadback:control-not-bound-to-operation` | `matchesBoundTerminalControl` (mixed-dual readback fallback)  | The "denied before, served after" fallback bound the control only by origin, method, path, query, and entity id. A 403 on `mutation transferOwner` at `/graphql` was accepted as the denied-before control for a readback of a different operation (`query auditLog`), so a bare mixed dual-tenant mutation confirmed.                    | The authoritative binding primitive `matchesBoundTerminalControl` now calls `protocolOperationsAgree` on the decoded requests. This also replaces its separate Next.js action-header check, which that primitive already performs. All callers (the composite receipt, the autodag, the v8 hydrate, and the fallback) bind by operation. Pins: `tests/composite-terminal-graphql-op-binding.test.ts` (end-to-end rejection plus a same-operation denied-before/served-after twin that still confirms, and primitive pins). |
| `src/server/protocol/codecs/graphql.ts:opIdOf:operation-key-aliasing`                              | `opIdOf`                                                      | A `__typename`-only operation has no root fields after `selectOperation` strips `__typename`. `opIdOf` then fell back to the client-chosen operation name, so `query adminUsers { __typename }` decoded to `gql:query:adminUsers`. It matched a `schema_role_annotation` premise, and intra-tenant RBAC confirmed against a clean server. | Meta-only operations key as `gql:<type>:__typename`. No root-field operation key can equal that, and the client-chosen name never enters the key. Pins: `tests/graphql-codec-meta-op-key.test.ts` (codec key, an RBAC rejection with `premise_operation_mismatch`, and a real root-field operation that still confirms).                                                                                                                                                                                                   |

## Notes

- Recall trade-off (fail-closed, intended): on GraphQL the mixed-dual readback guard cannot match a readback to the
  terminal by resource. The path `/graphql` carries no ids, and `sharesTree` needs two or more path segments. So a
  readback is only accepted through the fallback, and the fallback now needs a denied control on the readback's own
  operation. Matching a readback by resource for multiplexed transports (decoded argument and response ids) is a
  separate recall follow-up.
- Parity corpus cases feed the kernel directly, but the new behaviour lives in the binding sites. The pins are
  `@kernel` unit tests at those boundaries. Each one rejects after the fix and confirms on main, and each sits next to
  a clean twin that still confirms.

## R3-05 independent review (claude-opus-5-5)

- The binding at `matchesBoundTerminalControl` and the GraphQL meta-key change were verified fail-closed.
  `protocolOperationsAgree` performs the same Next.js action-header check when both entries are passed, so dropping
  the separate `nextActionHeadersAgree` call loses nothing. REST pairs still agree, and a transport mismatch now fails
  closed. Aliases key on the field, and introspection fields key as `gql:query:__schema`.
- Bypass pin authored by the reviewer: `r305-bh37-gql-aliased-denied-control-other-op-readback-fp`. A denied control
  on another operation is aliased to the readback's response key, so path, method, query, and response key all match
  and only the decoded operation differs. It confirms on main and rejects after the fix.
- Open follow-ups (outside this lease; both pre-existing on main):
  - **BH37-FU1 (constant fail-closed keys agree).** Every ambiguous or over-budget GraphQL document keys as
    `gql:truncated`, and every empty-hash persisted query keys as `gql:persisted:invalid`. `protocolOperationsAgree`
    therefore binds two unrelated such documents. Example: a 403 on a multi-operation document with no
    `operationName` witnesses a 200 readback of a different multi-operation document through the mixed-dual fallback.
    Fix at the shared primitive (`kernel/invariants/victim-setup-idor.ts` `protocolOperationsAgree`): sentinel keys
    never agree. The reviewer drafted pin `r305-bh37-gql-ambiguous-multi-op-truncated-key-control-fp`; it confirms
    on main and at this head, so it is not committed here.
  - **BH37-FU2 (v8 records carry no request body).** `v8-oracle-hydrate.ts` `toOracleRecord` never copies the request
    body onto `HostSignedRecord.requestBody`. Through `defaultTerminalOracleRegistry` / `kernel.evaluateTerminalOracle`,
    `opMismatch` therefore decodes every `POST /graphql` record as REST and binds by path alone. The pre-fix
    typed-denial branch had the same gap. Fix: hydrate `requestBody` from the host entry (`requestBody` /
    `requestJson`). `v8-oracle-hydrate.ts` sits at its size-baseline allowance.

## Independent re-review after the main merge (claude-opus-5-5)

- All three kernel-lane files were re-audited at `be43236a2`. `matchesBoundTerminalControl` only gains a condition:
  `protocolOperationsAgree` keeps the replaced Next-Action header check and fails a transport mismatch closed.
  `opMismatch` rejects a strict superset of what both predecessors rejected. The meta-only `__typename` key cannot
  equal any root-field key, and because unknown fragment spreads are invalid documents, a data-reading operation
  cannot fall into that key. No new accept path was found.
- Near-miss pin: `r305-bh37-gql-multiop-selected-other-op-denied-control-fp`. The denied control is a multi-operation
  document that textually contains the readback's `project` query, but `operationName` selects `auditLog`. It
  confirms with main's `composite-terminal.ts` and rejects at this head, which pins the binding to the selected
  operation rather than to the document text.
- JSON-RPC and Next.js action POST readbacks are not reads under `stepReadsState`, so on those transports the
  mixed-dual fallback cannot be reached. A JSON-RPC variant rejects on main too, so it was not committed.
