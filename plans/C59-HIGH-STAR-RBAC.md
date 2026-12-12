# C59-HIGH-STAR-RBAC — 4-lens seam audit kernel soundness blockers (P1-A, P1-B)

Council `c59`, kernel lane (R3-05). Stream `c59-audit-fix-kernel-soundness`, target `agents/c59-cutover` (`72302b683`).
The mandatory 4-lens read-only seam audit found two clean-twin false-positive paths that block promoting C59 to `main`.

| ID                   | Scope                                                                                                   |
| -------------------- | ------------------------------------------------------------------------------------------------------- |
| `C59-HIGH-STAR-RBAC` | Temporal shared-parent check (`resource_scoped_rbac`); pre-window staged-offer veto (`self_role_grant`) |

## What landed

- **Lens 3 P1-B, `src/server/kernel/oracles/resource-scoped-rbac.ts`.** The shared-parent / container check only ran
  on the spatial ablation, because `ancestryLinked(..., common = null)` skipped it. Under temporal ablation, if `R1`
  and `R2` sit in one folder `F`, minting `R1` legitimately seats principal_a in `F`. The kernel then read the 403 -> 200
  flip as a cross-resource leak (CT-RL1 folder inheritance). The fix splits `ancestryLinked` (a write or request binding
  that names both ids, checked for every premise) from `sharedContainer`, which both ablations now run:
  - temporal ablation: scoped to principal_a's own identity (the leaves of its anchored identity read);
  - spatial ablation: scoped to the identity both principal_a and the mate share (unchanged).

  The observed facts are each resource's custody exchange plus every granted read that binds its id. So a container
  that only an `R2` readback reveals (for example, `R2` was moved into `F` before the window) also links. If the walk
  budget runs out, the check fails closed.

- **Lens 1 P1-1 / Lens 3 P1-A, `src/server/kernel/oracles/self-role-grant.ts`.** `twinError` blocked third-party writes
  only between the two grants. An owner could therefore stage a promotion offer for principal_a and `P'` before
  `deniedBeforeG`, and both field-only replays would accept a sanctioned offer. Now any third-party committed-or-pending
  write before the twin's grant fails closed (`twin_origin_not_quiesced`) when it names either principal's attested
  identity in its request (path, raw / decoded body, non-credential headers) or its response. The attested identity is:
  - the value at `principalSelfIdentity.path` in each principal's own 2xx responses;
  - every alias key whose string value is fixed across each principal's records and differs between the two (for
    example, an email).

  If `P'` has no attested record, any such third-party write rejects. `hostMintedFresh: true` stays strictly required
  and is now pinned in the unit test.

- **Hop ceiling alignment.** The registered `MAX_REFRESH_CHAIN_HOPS` in
  `src/server/core/budgets/run-safety-budgets-authz.ts` was `8`, the kernel-local bound was `3`, and no test tied them
  together. The registered value is now the C59 §7 spec bound `3`. The kernel exports its mirror as
  `KERNEL_MAX_REFRESH_CHAIN_HOPS` (the pure kernel cannot import host modules), and `tests/kernel-self-role-grant.test.ts`
  pins the two as equal (same pattern as the scoped-lattice ceilings). The brief's lease path
  `src/server/run-safety-budgets-authz.ts` does not exist; the registered leaf lives under `core/budgets/`.

## Pins (all new FP pins confirm on the base kernel and reject after the fix)

- `tests/parity/corpus/r305-c59-temporal-shared-parent-inheritance-fp.json`: `shared-parent-temporal` and
  `shared-parent-readback-only-temporal` (`premise_resource_ancestry_linked`). Clean twin: unrelated roots under the
  temporal ablation confirms.
- `tests/parity/corpus/r305-c59-prestaged-offer-twin-fp.json`: staged offers under the schema premise and under the
  overbind premise, plus an offer staged for `P'` by email alias (`twin_origin_not_quiesced`). Clean twin: an unrelated
  owner write before the window confirms.
- Unit twins in `tests/kernel-resource-scoped-rbac.test.ts` and `tests/kernel-self-role-grant.test.ts`. These cover
  shared-org identity scope still confirming, a response-only mention, and a missing `P'` record.

## Residuals

- Shared-container detection and identity mentions are value-equality checks over observed leaves. A container or
  alias that never appears in the transcript stays undetected. A coincidental shared value fails closed (FN only).
