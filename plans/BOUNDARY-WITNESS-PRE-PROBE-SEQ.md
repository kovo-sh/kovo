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
