# BH86 bug hunt: kernel support sites bind controls to the decoded operation (audit ID ledger)

- Date: 2026-12-11
- Scope: the five bug-hunt sites whose control, witness or listed action was matched by method and path only:
  - `src/server/kernel/oracles/intra-tenant-rbac-premises.ts` (`validateServerPageGate`)
  - `src/server/kernel/support/missing-authentication.ts` (`assessMissingAuthenticationDifferential`)
  - `src/server/kernel/support/econ-binding.ts` (`ctlBound`)
  - `src/server/kernel/invariants/state-witness.ts` (`isRefusedMutationReadbackUnattributed`)
  - `src/server/verify/leads/rejection-tap.ts` (`toHostExchange`; not kernel-manifest, advisory lead admission)

  Also `scripts/evidence-binding-baseline.json`. Kernel lane (R3-05).

- Framing: defensive verification-kernel QA. On a single-endpoint API (GraphQL, JSON-RPC, tRPC), the method and path
  name every operation, so a witness on that path is evidence only for the same decoded operation. Every clean twin
  still confirms, so the clean path has 0 false negatives.

## Audit IDs

| ID                                                                                                                           | Surface                        | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                 | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/server/kernel/oracles/intra-tenant-rbac-premises.ts:validateServerPageGate:control-not-bound-to-operation`              | `server_page_gate` premise     | The owner-OK page, the member-denied page and the probe were bound by `samePathAndQuery` only. On `/graphql`, an owner query A (200) and a member query B (typed FORBIDDEN) validated the page gate for the member's 2xx mutation on another user. This also held when A and B were the same query.                                                                                     | `pageAddressesProbe` makes the page a path-addressed REST read. The probe must be REST or a Next action posted to that page, with the same path and query, and must share the page's origin through `bindEvidence`. The member-denied page must be the owner page's decoded operation (`bindEvidence` `operation`). A multiplexed endpoint names no page, so a denial there never gates another operation. The contradicting-success scan only vetoes, so it stays route-wide (exempt). Corpus: `r305-c32-review-bh86-page-gate-gql-cross-operation-fp` and `r305-c32-review-bh86-page-gate-gql-read-gate-vs-mutation-fp`. Their `c32Pins` confirm on base and reject on HEAD with `page_gate_owner_not_ok`. Each file's clean twin is the REST 307 server-redirect page gate with a Next-action probe, which still confirms. |
| `src/server/kernel/support/missing-authentication.ts:assessMissingAuthenticationDifferential:control-not-bound-to-operation` | CWE-306 control/probe pair     | The authenticated control and the anonymous probe were bound by method, route and origin. On one JSON-RPC (or GraphQL) endpoint, an admin create call as the control plus a public create call as the probe (both minting `result.id`) confirmed missing authentication.                                                                                                                | The pair must also bind through `bindEvidence` (`entryOperationRequirement`, the `operation` dimension over the recorded requests, `requestJson ?? requestBody`). That means the same transport, operation key and origin, with a codec sentinel opId or a repeated-key carrier treated as unobserved. Otherwise it is rejected as `operation_mismatch`. Corpus: `bh86-missing-auth-jsonrpc-cross-method-control-fp` and `bh86-missing-auth-graphql-cross-mutation-control-fp` confirm on base and reject on HEAD. Clean twin `bh86-missing-auth-jsonrpc-same-method-twin-tp` (same method, different canary arguments) confirms on both.                                                                                                                                                                                     |
| `src/server/kernel/support/econ-binding.ts:ctlBound:control-not-bound-to-operation`                                          | conserving benign control      | When the reads named no object, an in-window listed action counted as the control's operation by method plus `opKey` (route family and raw query). That key is identical for every `/graphql` operation. A listed wallet-select mutation before the final read gave `conserving_benign_control_verified` even though the read measured another account.                                 | Off REST, the listed action must be the control's exact request by `sameImpactTarget` (the `bindEvidence` object delegate: method, target, decoded operation and identical payload), so a shared sentinel opId never binds. When both requests decode as REST, the method plus route-family rule is unchanged. Corpus: `bh86-balance-control-graphql-listed-other-operation-switch-fp` confirms on base and rejects on HEAD. Clean twin `bh86-balance-control-graphql-listed-same-operation-twin-tp` (the listed action is a second call of the control's mutation) confirms on both.                                                                                                                                                                                                                                         |
| `src/server/kernel/invariants/state-witness.ts:isRefusedMutationReadbackUnattributed:control-not-bound-to-operation`         | decoy-anchor guard (R3-05 #34) | The early exit treated any non-read terminal on the readback's path as a mutation of that exact resource. On `/graphql` every mutation shares the path, so the guard never fired. A refused 403 `UpdateNote` on the victim's note, a 2xx decoy `SuggestEdit` naming that note as the terminal, and an unbracketed victim readback confirmed a write IDOR through the victim-setup path. | Off REST, the terminal is exempt only for refused mutations that are the same request by `sameImpactTarget`. When both decode as REST, the path still names the resource. For any other refused mutation, the readback needs a bracketing pre-probe baseline delta. The refused-mutation scan is veto polarity (it only adds a requirement), so it stays route-wide (exempt). Corpus: `bh86-vsi-graphql-decoy-anchor-refused-mutation-fp` confirms on base and rejects on HEAD (`victim_setup_idor_missing_readback`). The same case with the refused probe removed confirms on both trees, so this guard is what decides it. Clean twin `bh86-vsi-graphql-same-op-refused-retry-tp` (the same mutation refused once, then 2xx) confirms on both.                                                                             |
| `src/server/verify/leads/rejection-tap.ts:toHostExchange:control-not-bound-to-operation`                                     | lead admission witnesses       | Lead host exchanges were keyed by `leadOperationKey(method, path)`. `bindOp` then gave every wire exchange on the probe's path the probe's opId-bound key. On one `/graphql` endpoint, a viewer's 403 on mutation B and an anonymous 401 on query C were therefore admitted as same-operation witnesses for the rejected mutation A, producing a false escrowed lead.                   | Each recorded exchange (live record or KIS fact) carries its own decoded protocol opId from the shared `decodeProtocolRequest`. An exchange whose operation `bindEvidence` cannot observe, even bound against itself, is unobserved and witnesses nothing. That covers a codec sentinel opId and a repeated-key carrier. Only the probe takes the observation's opId, and only when the recorded probe decodes none. `bindOp` is deleted. Unit pins: `tests/lead-tap-protocol-operation-binding.test.ts`. The rejecting case fails on base, and the same-operation clean twin passes on both. `tests/verification-lead-supersede-key.test.ts` now records the rotate requests with their GraphQL body, since an opId-less record no longer witnesses an opId-bound lead.                                                      |

## Notes

- **Cycle constraint.** `evidence-binding.ts` reaches `econ-binding.ts` and `state-witness.ts` through
  `composite-terminal.ts`, so importing it from either adds new runtime cycles (`check-unwired` new-cycle FAIL).
  Those two bind through `sameImpactTarget` (`impact-step-binding.ts`), the same delegate C-BIND-2A uses.
  `missing-authentication.ts`, `intra-tenant-rbac-premises.ts` and `rejection-tap.ts` call `bindEvidence`
  directly. `intra-tenant-rbac-premises.ts` leaves `oracleFilesWithoutBindingImport`.
- **Baseline.**
  - Removed from the residuals: `validateServerPageGate`, `assessMissingAuthenticationDifferential`, `ctlBound` and
    `isRefusedMutationReadbackUnattributed`.
  - Moved to exempt, one veto-polarity selection each: the two route-wide scans described above.
  - Stale exemptions pruned: `assessMissingAuthenticationBoundary` and `assessMissingAuthenticationClaim`, which now
    reach the binding layer.
  - The other `BH86-KERNEL-SELECTION-BINDING` residuals are in files outside this stream's lease and stay ticketed.
- **Corpus reach.** The page-gate pins evaluate through `c32Pins` (`tests/intra-tenant-rbac-dynamic-premises.test.ts`).
  Their top-level generic `proofReceipt` path rejects on both trees (`proof_receipt/impact:oracle_disagreement`).
  The lead-tap pins are unit pins, because lead admission is not reachable from the corpus.
- **Residuals (not fixed here).**
  - REST handlers that dispatch on a body field (`{"action": …}` on one route) still share an operation for
    missing-auth. `protocolOperationsAgree` is trivially true for REST, and a body-field dispatch key needs
    host-attested dispatch facts, as in the BH36 notes.
  - The decoy-anchor guard reads the HTTP status, so a refusal sent as a 200 with typed GraphQL errors never
    triggers it. That is pre-existing.
  - Lead `objectRef` is still origin + path. Witness selection is now operation-bound through `operationKey`.

## R3-05 review

- **Round 1** (`claude-opus-5-5`, fresh session): REJECT.
  - **P0.** The first version bound through `protocolOperationsAgree`, which compares only `operationKey` off REST.
    Two different persisted GraphQL documents, sent with an empty `persistedQuery` extension, both decode to the
    sentinel `gql:persisted:invalid`, so they agreed. This still confirmed missing authentication and the conserving
    control.
  - **P1.** The same gap existed for `gql:truncated` (multi-operation documents with an unresolved `operationName`)
    and for lead keys.
  - **P1.** `econ-binding` and `state-witness` decoded `requestJson` only. That is moot: `HydratableEntry` carries
    no `requestBody`.
  - **Fixed.** Sites route through `bindEvidence` (sentinels are unobserved) or through `sameImpactTarget` (identical
    payload). Lead exchanges must bind against themselves.
  - **Reviewer cases.** These confirm on base and reject on HEAD:
    - `r305-bh86-review1-missing-auth-graphql-persisted-documentid-cross-op-fp`
    - `r305-bh86-review1-balance-control-persisted-documentid-listed-switch-fp`
    - `r305-bh86-review1-missing-auth-graphql-unknown-operationname-cross-op-fp`
  - **Residual (P1, pre-existing on base).** A JSON-RPC 1.0-style body with no `jsonrpc` member decodes as REST, so
    a body-dispatched cross-method pair still confirms missing authentication on base and HEAD. It belongs to the
    REST body-dispatch class, and binding it needs host-attested dispatch facts. Follow-up ticket:
    `BH86-REST-BODY-DISPATCH`.
- **Round 2** (`claude-opus-5-5`, fresh session): APPROVE.
  - **Round-1 findings closed.** All round-1 cases and BH86 pins reject on HEAD, and every clean twin confirms.
  - **No permissiveness.** Every site only adds conjuncts.
  - **Reviewer bypass case.** `r305-bh86-review2-missing-auth-jsonrpc-batch-cross-method-control-fp` wraps the
    cross-method calls in one-element JSON-RPC batches. It confirms on base and rejects on HEAD. Its clean twin,
    `r305-bh86-review2-missing-auth-jsonrpc-batch-same-method-twin-tp`, confirms on both.
  - **F2 hardening applied.** `restPair` in `econ-binding.ts` / `state-witness.ts` no longer treats an over-budget
    body (`OVERSIZED_OP_ID`) as a REST operation. That case now needs `sameImpactTarget`, which is strictly narrower.
  - **Follow-ups (P1, pre-existing on base, outside BH86).**
    - `BH86-MINTED-ID-ROOT-FIELD`: in a multi-root GraphQL mutation (a protected root plus a public root, same
      document on both arms), `mintedResourceKey` does not attribute the minted id to its root field. A silently
      null protected root plus a public root that mints an id confirms CWE-306.
    - `BH86-REST-BODY-DISPATCH`: form-urlencoded GraphQL and unparseable documents decode as REST, joining the REST
      body-dispatch residual.
