# DA2-K3: registered-budget kernel JSON walker (audit ID ledger)

- Date: 2026-12-09
- Source: Deep Audit R2, lane L02 (findings P0-2 and P1-4).
- Scope: `src/server/kernel/support/bounded-json-walk.ts` (new confirmation-kernel leaf),
  `src/server/kernel/invariants/baseline-disclosure.ts`, `src/server/kernel/invariants/victim-setup-idor.ts`.
- Framing: defensive verification-kernel QA. The walk is bounded only by registered ceilings
  (`WITNESS_RESPONSE_MAX_JSON_LEAVES` nodes, `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` depth) and returns
  `{ kind: 'complete' } | { kind: 'budget_exhausted' }`. Truncation never proves absence.
- Layering: kernel purity forbids `kernel -> run-safety-budgets.ts`, and the layer DAG forbids `core -> kernel`. The
  walker therefore holds `kovo-cap: physical:` mirrors (`KERNEL_JSON_WALK_MAX_NODES` / `_DEPTH`, the `MAX_WIRE_LEAVES`
  precedent). `tests/kernel-json-walker.test.ts` pins them equal to the registered values.

## Audit IDs

| ID           | Surface                                                     | Defect                                                                                                                                                                                                                                       | Guard                                                                                                                                                                                                                                            |
| ------------ | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| DA2-L02-P0-2 | `isReadOnlyDirectoryOrMetadataImpact` directory-only walker | The walk stopped silently after 32 array elements, 128 keys, or depth 4 and treated the unseen remainder as directory-only. This vetoed real cross-tenant disclosures past element 32 or depth 4.                                            | `walkJsonBounded` visits every node within the registered budget. The veto fails closed: an all-catalog prefix that hits `budget_exhausted` stays directory-only (R3-05). Clean catalog-only listings of any length reject. |
| DA2-L02-P1-4 | victim-setup IDOR prior-visibility / previously-seen sets   | `walkJson` cut arrays at 32 elements and depth 5. Per-call `stop` caps (128 / 256 / 512 values) also truncated the prior-attacker, request-value, and pre-write sets, so a value the attacker saw past element 32 could bypass the FP guard. | Shared walker plus fail-closed exhaustion. A truncated prior read, terminal request, setup response, or pre-write baseline never proves a value unseen. `entryContainsTokenInNonCredTarget` takes a required `onExhausted` answer per call site. |

## Pins

- Rung-1: `tests/kernel-json-walker.test.ts`. It covers walker ceilings, directory-only TP/FP past element 32 and depth 4, the prior-visible value at index 40 (FP), the over-budget prior read (fails closed), and a victim value at index 40 (TP).
- Corpus: `tests/parity/corpus/da2-k3-vsi-prior-visible-index-40-fp.json`,
  `tests/parity/corpus/da2-k3-directory-listing-element-35-content-tp.json`,
  `tests/parity/corpus/da2-k3-directory-listing-40-clean-fp.json`,
  `tests/parity/corpus/r3-05-da2-k3-directory-listing-over-budget-clean-fp.json` (R3-05: over-budget clean listing must reject).

## Follow-up

- `hasSubstantiveJsonValue` (victim-setup-idor) still takes a 32-element / depth-5 prefix. It is a positive-presence
  check, so truncation can only reject (FN), never confirm. Route it through `walkJsonBounded` in a follow-up stream.
