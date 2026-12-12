# TENANCY-CANARY-SEEDS-WRITE-PUB: grant-seed ledger parity, collateral own-object delete, peer baseline hint

- Date: 2026-12-12
- Stream: `fix-tenancy-canary-seeds-write-pub-and-peer-hint` (kernel, R3-05 review lane)
- Scope: `src/server/kernel/oracles/tenancy-canary.ts`, `src/server/verify/coding-prove/prove-host-settlement.ts`

## Audit IDs

### TENANCY-CANARY-SEEDS-WRITE-PUB

1. **Grant-seed ledger parity (settlement) + explicit `grant_seed` purpose (kernel type).** The tenancy settlement
   built `hostMintLedger` from in-round mints only, plus the one read-mode grant seed it bound. The live seam
   (`seedHostMintLedgerFromGrant`) carries every grant seed. So a host grant-attested `kovo_tc_*` persona seed that
   the probe carried was absent from the kernel's handle-veto skip set (`hostMinted`), and principal_b's readback
   echoing it made it look like a victim-issued handle (`intervening_share_or_grant`). The settlement now forwards
   every authenticated tenant persona's `seedMarkers`, which the grant admitted under the host marker grammar.
   Each one becomes a `HostCanaryMintRecord` with the new purpose `grant_seed`.
   - Why a distinct purpose: a `victim_seed` record without an anchor would let a `victim_baseline_id` round that
     happens to name a seed marker re-bind as a seed round. `grant_seed` binds nothing. Only purpose-agnostic
     readers see it: `hostMinted`, which skips high-entropy canaries only, and `canaryOwnershipVeto`, which only
     tightens because a grant seed owned outside the victim tenant now vetoes.
   - The required-field shape came for free. `hostMintLedger` is already a required kernel input (Law 8), so no new
     optional field was added. A new required field would also have broken about 70 out-of-lease test fixtures.
   - Not done, on purpose: persona markers that fail the host marker grammar are dropped by
     `seedHostMintLedgerFromGrant` (`seed_marker_not_host_minted`, fail closed), so they are never host-attested.
     Persona credentials never enter the kernel. The settlement holds only credential fingerprints, and secrets
     stay in host custody. Weak (below the entropy floor) grant seeds still count as handle candidates, under the
     existing `hostMinted` policy.
   - 0 FP: a share code issued to principal_b that is not in the seed ledger still vetoes the same way.
2. **Peer baseline hint (settlement, host facts only).** A `peerIsolation` round rejected with
   `missing_attacker_baseline_control` now gets a concrete fix line. It names
   `kovo.get('<probe persona>', '<probe path minus last segment>', { role: 'attackerBaseline' })` with no query and
   no body, placed between `victimSetup` (read) or `beforeRead` (write/delete) and the probe.
3. **Collateral own-object delete (kernel).** In delete mode, any committed in-window mutation vetoed
   `intervening_mutation`, including the attacker's own delete of a different object. The window veto now skips
   an exchange only when ALL of these hold:
   - the attacker persona and tenant sent it (not peer, not anon);
   - it is REST, with the same method as the probe;
   - its path differs from the probe path in exactly ONE segment, and that segment is plain (no percent-encoding,
     not `.`/`..`);
   - it has no query and no body;
   - it never names a victim target id or the victim canary in its request or response;
   - its differing id appears in no victim-side view (anchor, victimSetup, beforeRead response or request). This
     guards against cascade parents and aliases.

   Every other mutation still vetoes. Write mode is unchanged. Own-object-only probes still reject on target binding.

### Fix 3 (write-mode publicness pass-through) not taken

The stream also asked to forward write mode into `tenancy-visibility.ts`, so that read-publicness would not veto
cross-tenant writes. That fix was already shipped and withdrawn (`plans/JUDGE-C-PUBLIC-VISIBILITY-VETO.md`, post-merge
P0 `pmr-b0d32e6c9335`). Six independent R3-05 reviews each built a live write FP, nine pins
(`r305-review*-tenancy-write-*-fp`) are in place, and the closing note needs a structural (wire / attested)
write-grant witness rather than a lexical strip. A lexical strip would also break seam rule R2.
`tenancy-visibility.ts` is outside this lease too. It stays a follow-up for a structural witness stream.

## Tests and 0-FP pins

- `tests/kernel-tenancy-canary-seeds-write-pub.test.ts` (<5s):
  - grant-seed skip: TP, plus a real share code that still vetoes;
  - collateral delete: TP, plus fail-closed twins for a victim-referenced id, a body, a query, a victim-side delete,
    another route or method, and dot or multi-segment paths;
  - clean twins: a denied probe and a surviving canary;
  - own-object-only probe;
  - loopback prove-host peer hint.
- Rejecting parity pins:
  - `r305-tenancy-canary-seed-skip-real-share-fp` (`tenancy_canary/intervening_share_or_grant`);
  - `r305-tenancy-canary-seed-collateral-delete-referenced-id-fp` (`tenancy_canary/intervening_mutation`; without
    the victim view's `parentId` reference the same transcript confirms).
- Residual risk: a clean app whose attacker-owned object cascades into a victim object that names it in no
  victim-side view would read as a confirmed delete. That is a cross-tenant integrity defect in its own right.
