# C54 K3-OOB-RB-KIND: exact Tier-A readback receipt kinds (audit ID ledger)

- Date: 2026-12-11
- Stream: `fix-oob-readback-kind-p0` (closes post-merge review `pmr-2807593cc8da`, Kernel M4)
- Scope: `src/server/kernel/oracles/oob-custody.ts` (`boundaryTier`, `readbackShapeOk`).
- Framing: defensive verification-kernel QA. Tier A trusts only the host assembly's exact readback receipt kinds
  (`READBACK_RECEIPT_KINDS` in `src/server/verify/coding-prove/support/oob-custody-assembly.ts`).

## Change IDs

| ID                 | Kernel surface        | Change                                                                                                                                                                                                                                                                                                                                                           | Pin                                                                                                     |
| ------------------ | --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| C54-K3-OOB-RB-KIND | Tier A readback shape | A present `boundary.readback` must be a plain object with a 128-bit hex `responseSecret` and a plain-object receipt with well-typed fields and an exact (`===`, case-sensitive, untrimmed) `receiptKind` of `readback_served` or `internal_hit`. Anything else fails closed as `oob_readback_unattested` and no longer falls through to the blind internal tier. | `tests/kernel-oob-internal-service.test.ts`, parity case `r3-05-oob-custody-lookalike-readback-kind-fp` |

## Root cause

`readbackTier` returned `oob_readback_unattested` for a malformed or lookalike-kind readback, but `boundaryTier` treated
that as a soft miss and went on to evaluate Tier B, so a well-formed blind `internal_hit` confirmed
`internal_service_boundary` even though the readback evidence was malformed. The pin's 7 FP shapes (zero-width-suffixed,
uppercase, and space-padded `readback_served`, space-padded `internal_hit`, scalar-string readback, empty-object readback,
string receipt) all confirm on the pre-fix kernel. Each one confirms the blind tier once its readback is removed.

Exact `readback_served` and `internal_hit` readbacks keep confirming `response_secret_readback`, including the live
loopback Tier A `internal_hit` prove-host test. Timing / digest / isolation failures of a well-formed readback are
unchanged: they still fall through to Tier B as before.
