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

## C60 EvidenceView migration (stream `c59-evidence-view-migrate-and-cert`)

C59's three new kernel files now read raw custody only through the landed S1d seal (`sealLiveEvidenceView`,
`fact_exchanges` source, `legacy_host_window` custody), so `scripts/check-kernel-evidence-firewall.ts` reports zero
findings for them without growing `scripts/evidence-view-pending.json`. None of them imports `host-window.ts` or reads
`seq` / `requestJson` / `requestBody` / `responseBody` / `query`.

- `scoped-capability-lattice.ts` exports `sealFactCustodyView` (one sealed view per fact set, shared by the lattice and
  both oracles) and `quiesceRangeCovers`.
- Order: `precedes(a, b)` is `view.order(a, b) === 'before'`. Under legacy host-window custody this is the same rule:
  seq-only for wholly unstamped pairs, stamps for wholly stamped pairs, and never `before` for a mixed pair.
- Window: `mayLieInWindow` is `FactCustodyView.mayLieIn`. A wholly unstamped window keeps exact parity
  (`view.placeIn(...) === 'inside'`, so seq strictly inside). A wholly stamped window holds every arm that is not
  `before` or `after` all cited arms. That is a superset of the old stamp hull. A partially stamped window, an unstamped
  `x` against stamped arms, or an unsealed `x` (no response status) always lies inside it (fail closed).
- `R1` mint order: the mints are listed in transcript order. Fact-graph integrity makes transcript order equal seq
  order, so the old `seq` sort is unchanged.
- Quiesce coverage: `[fromSeq, toSeq]` covers the transcript iff the transcript, bracketed by `fromSeq - 1` and
  `toSeq + 1`, keeps the fact graph's strictly increasing non-negative integer seq integrity. Only the builder compares
  seq. A bound that is negative or not an integer now fails closed. It used to be compared numerically.
- Request bodies: raw wire text from `view.rawBodyText`, JSON-decoded locally. The operation dimension still goes
  through `bindEvidence(operationRequirement(...))`. It is now fed the sealed wire text instead of the host's
  pre-parsed `requestJson`. In both oracles, a body kept only pre-parsed (`pre_parsed_lossy`) or an unsealed exchange
  makes `body` / `requestText` / `requestLeaves` / the operation binding unobserved. `sameTarget` is then false,
  mentions count as present, and walks are exhausted: all fail closed.
- Lattice exception: `requestMentions` reads a pre-parsed-only body through the fact graph's decoded `args`, the same
  values `slotValues` already binds. It fails closed when that decode failed (`!decodeSucceeded`) or the exchange is
  unsealed.
- Response text: `view.rawBodyText(x, 'response')`. A truncated body is now `null`, so `served` is `null` and
  `exchangeText` is `null` (fail closed). It used to compare or scan the cut text.
- `scripts/evidence-binding-baseline.json`: `protocol-state-mass-premise.ts::assessMassPremise` now holds 3 raw
  selections, not 2. The count went stale when `origin/main` was merged, and only the reason string's count changed.

Residual: an unanswered (status `null`) exchange is not admitted by the seal. Its request can no longer be read for
mentions, so it now counts as naming every id (fail closed). That is FN-only. A sealed request-plane accessor for
unanswered exchanges would recover recall.
