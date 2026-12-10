# BLK-W1-TIMING-AND-TEMPORAL-PRUNE — prod-dead revocation attestation + self-declared busy-wait blocklist

BL-AUDIT-KERNEL Wave 1 (R3-05 kernel lane, stream `blk-w1-timing-and-temporal-prune`). Deletion-only kernel
change: every verdict that still confirms confirmed before; no new confirming path.

| ID          | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BLK-W1-01` | `temporal-revocation.ts`: delete `createHostRevocationWitness` / `HostRevocationWitness` / `RevocationClaims` (no production producer; only tests and the clean-world sim minted it) and the `role_downgrade` kind + `downgradedRoleControl` branch (the sole prod caller, `prove.revocation`, never supplies a downgraded-role control, so it always failed `downgraded_role_control_missing`). Every caller-labelled revocation now confirms only through a host-witnessed `401` effect on another surface; `role_downgrade` rejects `unknown_revocation_kind`. |
| `BLK-W1-02` | `timing-dose.ts`: delete the self-declared `NONLINEAR_BUSY_WAIT_MECHANISMS` blocklist and the `timing_dose_mechanism_banned` code. The `LINEAR_SLEEP_MECHANISMS` allowlist already rejects every former entry (`timing_dose_mechanism_unknown`); all statistical / provenance gates are unchanged.                                                                                                                                                                                                                                                                |
| `BLK-W1-03` | R3-05 review fix (`temporal-revocation.ts`): with the attestation retired the witnessed revocation effect is the sole substantiator, so its pair must sit on an origin related to the replayed surface (same `wireOriginsRelated` rule as the revocation event); an effect on an unrelated origin rejects `revocation_effect_unwitnessed`. Pinned by `r305-c23-fp-revocation-cross-origin-effect-decoy`.                                                                                                                                                          |

Corpus: c23 clean twins that confirmed through the retired attestation now carry a host-witnessed `revocationEffect`
(same binding `2xx` before / `401` after on another read surface); FP pins rejected before the effect gate gained the
same effect, so each still isolates its own defect. The `role_downgrade` clean twin is retired; its bypass pins now
reject `unknown_revocation_kind`. The clean-world sim's `revocation` flaw becomes a partial revocation (only the account
surface re-checks the session store), so liveness confirms through a real witnessed effect.

Residual (lead lattice, not kernel verdicts): `timing_dose_mechanism_unknown` is classified `taxonomy_unclassified` in
`reject-lattice.ts`, whereas the retired `timing_dose_mechanism_banned` was `refuted` (hard drop).

Residual (R3-05 review, not fixed): the effect surface may share the replayed pathname with a different query string (`exchangeSurface` keys the raw path); a pathname rule would cost recall on single-endpoint RPC / GraphQL apps.
