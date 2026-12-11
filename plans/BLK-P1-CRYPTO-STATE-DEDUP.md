# BLK-P1-CRYPTO-STATE-DEDUP — crypto-forgery / state-witness dedup and soundness

BL-AUDIT-KERNEL Wave 0, P1 (kernel, R3-05 review lane). Approved under `DECISION: BL-AUDIT-KERNEL -> c`.

| ID          | Change                                                                                                                                                                                                                                                    |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BLK-P1-01` | One pre-probe baseline-delta implementation: `hasPreProbeBaselineDelta` (crypto-forgery) and the state-witness copy are merged into `preProbeBaselineFingerprints` / `hasBracketingBaselineDelta` in `crypto-forgery.ts`; state-witness re-exports them.  |
| `BLK-P1-02` | `isControlDeniedAction` (v8-oracle-hydrate) is monotonic: a denied control vouches for a probe only when it strictly precedes it (host timestamp, then host seq on ties); missing timestamps fail closed.                                                 |
| `BLK-P1-03` | `verifyStateTransitionWitness` enforces ablation credential parity when the toHop is anonymous (and uses no DAG-derived capability): a credentialed denial never proves the anonymous read depends on fromHop.                                            |
| `BLK-P1-04` | Deferred: swapping the English `EXPORT_SEG_RE` for a wire `Content-Disposition` signal re-confirms the pinned FP `wbcp-single-hop-undeclared-export-hop-fp` (JSON readback, no disposition header); it needs a structural replacement, not a header swap. |
