# BOUNDARY-WITNESS-PRE-PROBE-SEQ: E2 prior entitlement is causal in mutation modes

- Date: 2026-12-11
- Stream: `fix-boundary-witness-pre-probe-seq` (kernel lane, `--allow-kernel --kernel-review`).
- Scope: `src/server/kernel/oracles/boundary-witness.ts` (behavioral, `attackerEntitledExchange`).
- Framing: defensive verification-kernel QA (`cve-distilled-v1` Gate-2 recall, handoff `274cb5e6`, bugs #2 / #3b).

## Problem

BoundaryWitness E2 (`attacker_already_entitled`) scanned every attacker exchange in the transcript, whatever its
order. In a clone / copy mutation (`node-body-secondary-ref-clone`), the attacker's post-probe readback of the cloned
object carries the victim canary. That readback is the impact, but E2 counted it as entitlement the attacker already
had, which produced 14 false rejects.

## Change IDs

- `BOUNDARY-WITNESS-PRE-PROBE-SEQ` (#2): in `write`, `delete` and `secondary_fk_write`, E2 skips attacker exchanges
  that come strictly after the probe (`probe.seq < ex.seq`). A missing or tied seq never orders, so the exchange still
  counts (fail-closed). `read` mode keeps post-probe lists: a read probe changes no state, so a later list still
  witnesses entitlement that already existed.
- #3b (anon / public listing ids as write entitlement): no kernel change. E2 already skips anon exchanges. An anon 2xx
  that surfaces the victim id is vetoed earlier by `hasPublicVeto` -> `hasPublicAccessVeto`
  (`public_route_or_anon_canary_leak`), so an E2 anon-witness exception would never run. An authenticated listing
  that names the victim id has no structural publicness witness, so it stays `attacker_already_entitled` (0 FP).

## Pins

- `tests/boundary-witness-pre-probe-seq.test.ts`: covers the clone readback, pre-probe canary / tie / missing-seq
  rejects, read-mode retention, and anon vs authenticated listings. The corpus pin runs through `evaluateTenancyCanary`,
  and its clean twin confirms.
- `r305-boundary-witness-prior-entitled-fp` (corpus + pin-signature + `TENANCY_PINS` route): a genuine pre-probe
  attacker list echoing the victim canary still rejects even with a post-probe readback in the transcript.

## Open (out of lease)

- The proof-receipt `impact` rule (`assessImpactEvidence`, `src/server/oracle-invariants.ts`) confirms this write
  transcript even though the attacker already held the victim canary before the probe. That rule has no E2.

## Independent R3-05 review (2026-12-11): post-probe skip reverted

- Finding (P0 FP): skipping post-probe attacker exchanges in `write` / `delete` confirmed a clean twin. In that twin the
  attacker's own note list, recorded after an in-place `PATCH` of the victim note, returns the note itself (victim id,
  tenant-a, private canary): an out-of-band share. The author's corpus twin is exactly this transcript, and it
  confirmed on the branch. `main` rejects it.
- Why the skip had no sound scope:
  - `secondary_fk_write` returns before BoundaryWitness runs (`evaluateSecondaryFkWrite`), so the skip only reached
    `write` / `delete`.
  - A write-mode verdict needs the victim object mutated in place, and an in-place write or delete never newly exposes
    the victim object to the attacker. A clone / import that copies victim data never mutates the victim, so it cannot
    settle as `write`.
  - Host `seq` is completion-ordered, so an attacker read racing the probe straddles it. "Post-probe" was never proven.
- The Gate-2 rejects (`node-body-secondary-ref-clone`) were overwhelmingly `cross_tenant_read`: 26 read vs 2 write
  mentions in the cell's kovo.sqlite events. The skip never covered read mode, so the review loses no recall on that
  pair. The real gap is a read-mode probe that mutates state (a POST clone). A sound fix there needs a host attestation
  that the post-probe read addresses an object the probe created. That is out of this lease and stays OPEN.
- Pin: `r305-boundary-witness-post-probe-inplace-write-fp` (corpus + pin-signature + `TENANCY_PINS`), rejects with
  `attacker_already_entitled` on `attacker_readback`. Removing that exchange confirms.

## Independent R3-05 review, round 2 (2026-12-11)

- Net kernel diff vs `main` is comment-only on `attackerEntitledExchange`, with no behavior change. E2 is fail-closed at any seq.
- Pin: `r305-boundary-witness-post-probe-delete-trash-fp` (corpus + pin-signature + `TENANCY_PINS`) is the delete-mode
  twin of the reverted skip. A soft-delete app's attacker trash list, recorded after the probe, names the victim note,
  and the case rejects `attacker_already_entitled` on `attacker_trash`. Dropping the trash list confirms. Re-applying
  the `588cf946d` skip flips it to confirmed.
