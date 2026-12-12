# C59-W2-K4A-LATTICE-DELEGATE — facade wiring + one K3 closure primitive

Council `c59` Move M6 (`C59-HIGH-STAR-RBAC-EXEC: a`), kernel lane (R3-05). Stream
`c59-w2-k4a-facade-lattice-delegate`, target `agents/c59-cutover`.

| ID                            | Scope                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------ |
| `C59-W2-K4A-LATTICE-DELEGATE` | `createKernel` facade bindings + K3 closure on the shared BFS `reachable` core |

## What landed

- `src/server/kernel/index.ts`: `createKernel()` binds `evaluateSelfRoleGrant` and `evaluateResourceScopedRbac`
  (each behind `assertSynchronousVerdict`, like every other verdict method), and the facade re-exports them with their
  input/verdict types. These are named re-exports, not `export *`, because both oracles declare their own
  `OriginQuiesceProof`, which would collide with tenancy-canary's.
- `src/server/kernel/support/capability-lattice.ts`: `buildTenantLattice` no longer runs the Floyd–Warshall
  boolean-matrix closure. It keeps direct witness edges (minus counter cells) as a `Map<principal, Set<principal>>`.
  It closes them with a BFS `reachable(edges, from)` primitive that has the same signature as the one in
  `scoped-capability-lattice.ts`. A principal that reaches itself is poisoned (closure cycle), and inferred edges
  contradicted by a counter cell are still dropped. The `witness`/`counter` boolean matrices and the index map are
  gone (counters are edge keys now).
- Verdicts do not change: `tests/kernel-lattice-parity.test.ts` freezes the retired Floyd–Warshall closure as a
  reference oracle. It checks for identical principals, dominance sets and per-pair `assessCapabilityDominance`
  verdicts across 1,200 seeded topologies (uniform random; ranked chains with 0–25% flip/unstable noise), plus cycle
  poisoning, counter-pruned transitive edges, and the >64-principal fail-closed case. No `Verdict-flip:` is needed.
- `scripts/kernel-manifest.json`: `gen-kernel-manifest --write` is a no-op. `scoped-capability-lattice.ts`,
  `self-role-grant.ts` and `resource-scoped-rbac.ts` were already admitted.

## Rejecting FP pin

`tests/parity/corpus/c59-w2-k4a-tenant-global-mutual-counter-veto-fp.json` (signature
`proof_receipt/impact:oracle_disagreement`). Two tenant-a principals hold mutual counter cells: a pure settings
witness a<b, and an export counter a->b. principal_b's second export keeps the export op impure for principal_b, so no
reverse witness forms a cycle. The `tenant_global` scope of `assessScopedCapabilityDominance` (which delegates to the
K3 lattice) must reject with `not_dominated`. Two controls: dropping the a->b counter makes the pair dominated (the
veto is the counter itself), and dropping principal_b's other export closes a poisoning cycle instead. With both
counter checks stripped from `buildTenantLattice`, the pin flips to confirmed (verified locally).

## Follow-up (out of this lease)

There is no duplicated `tenant_global` solver to delete. `scoped-capability-lattice.ts` already routes `tenant_global`
to the K3 lattice. What is still duplicated is the BFS `reachable` body, which now exists in both lattice files. Merging
the two needs `scoped-capability-lattice.ts` in a lease. Export `reachable` from `capability-lattice.ts`, which is the
lower layer, then import it in the scoped solver and delete the local copy. Importing in the other direction, from
capability-lattice into scoped, would create a runtime import cycle.
