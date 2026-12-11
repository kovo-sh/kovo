# BLK-P1: K3 capability-lattice leaf walk fails closed (audit ID ledger)

- Date: 2026-12-10
- Scope: `src/server/kernel/support/json-leaves.ts` and `src/server/kernel/support/capability-lattice.ts`. Both are
  confirmation-kernel support files.
- Framing: defensive verification-kernel QA. `collectLeaves` reports `complete | budget_exhausted` (the same vocabulary
  as `walkJsonBounded`). A request body nested past the leaf-depth ceiling is never treated as proving that a
  principal is absent.

## Audit IDs

| ID            | Surface                                                     | Defect                                                                                                                                                                                                                                                    | Guard                                                                                                                                                                                                                       |
| ------------- | ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BLK-P1-01     | `collectLeaves` / `referencesSubject` (K3 owner-demotion)   | The leaf walk stopped silently at depth 16. A privilege change that named a principal only past the ceiling did not advance the stale epoch, so stale witness evidence survived.                                                                            | `collectLeaves` returns `budget_exhausted`, and `referencesSubject` returns `yes / no / unknown`. Mutation binding requires `yes`.                                                                                           |
| BLK-P1-R305-1 | `evaluateSuperiorTargetMutation` stale-epoch rule (R3-05)   | Treating `unknown` as an epoch advance also dropped pre-epoch counter cells. Any unrelated deep-body write then let a peer pair with a real counter cell confirm an inferior-actor demotion from the post-epoch witness alone. | An epoch candidate with no seen reference and an incomplete walk rejects with `leaf_walk_budget_exhausted`. Writes that a seen reference proves name a principal still advance the epoch.                                    |

## Pins

- Rung-1: `tests/kernel-k3-capability-lattice.test.ts` (the `bounded-leaves FP` cases).
- Corpus: `tests/parity/corpus/r305-k3-lattice-deep-body-epoch-counter-drop-fp.json`.
