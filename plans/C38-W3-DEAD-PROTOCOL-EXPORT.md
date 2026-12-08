# C38-W3: dead protocol export after the Option-7 investigator deletion (audit ID ledger)

- Date: 2026-12-08
- Scope: `src/server/protocol/operation-ir.ts` (confirmation-kernel manifest file) and its barrel
  `src/server/protocol/index.ts`.
- Framing: defensive verification-kernel QA. Pure dead-code removal; no decode, semantic-outcome, or verdict path changes.

## Audit IDs

| ID | Surface | Defect | Guard |
|----|---------|--------|-------|
| C38-W3-01 | `describeSemanticOutcome` (protocol operation IR) | Its only caller, the Option-7 investigator tool-outcome summary, was deleted in C38 W3 S5a/S5b. The export became unreferenced and `scripts/check-unwired.ts` failed it as `new-unwired-export`. Restoring the `main` version of the file is not possible without keeping a dead export or raising the down-only unwired baseline. | Delete the function and its barrel re-export. `decodeProtocolRequest`, `decodeProtocolResponse`, `semanticHttpStatus`, `isSemanticSuccess`, and `isSemanticDenial` are unchanged. `check-unwired` keeps the export from coming back without a caller. Needs independent R3-05 review before merge, because the file is in the kernel manifest. |

## Residuals

- None. The removed helper only produced investigator-facing hint text; no kernel verdict ever read it.
