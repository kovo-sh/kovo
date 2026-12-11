# BLK-P1: script-replay & composite-script receipt soundness (audit ID ledger)

- Date: 2026-12-10
- Scope: `src/server/kernel/receipts/script-replay.ts`, `src/server/kernel/receipts/composite-script.ts`.
- Framing: defensive verification-kernel QA (BL-AUDIT-KERNEL Wave 0, `DECISION: BL-AUDIT-KERNEL -> c`). Tightening
  only: no previously rejected input can now confirm.
- Pins: `tests/kernel-script-receipts-soundness.test.ts` (each rejecting shape next to its confirming clean twin).

## Audit IDs

| ID         | Surface                            | Defect                                                                                                                                                          | Guard                                                                                                                                                         |
| ---------- | ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BLK-P1-F6  | script-replay confirmation         | `evaluateScriptReplayVerdict` trusted the shell's `oraclePassed` alone, so an attempt still carrying a `rejectedBy` or the unhandled-5xx marker could confirm.  | Every attempt must have `rejectedBy === null` and an array `missingEvidence` without the shared `SERVER_ERROR_MISSING_EVIDENCE` marker, else `oracle_failed`. |
| BLK-P1-F7  | 5xx exemption for injection claims | A `body_contains` claim exempted its cited 5xx whenever the free-form `vulnClass` matched a substring regex, so any label containing the substring exempted it. | The class resolves through `lookupVulnTaxonomy` and must belong to the `injection-input` taxonomy category AND keep main's error-based label match (R3-05: category alone newly exempted xxe/smuggling/deserialization/prototype-pollution labels); unregistered labels never exempt.                 |
| BLK-P1-F8  | composite double-replay agreement  | `compositeProofsAgreeAcrossAttempts` compared normalized terminal endpoints, so two composites with no resolvable endpoint agreed (`'' === ''`).                | Both normalized terminal endpoints must be non-empty before chain identity can agree.                                                                         |
| BLK-P1-F13 | script-replay truncation ceilings  | Preview / title-comparison `.slice` ceilings were unnamed inline literals.                                                                                      | Named kernel-local constants with `kovo-cap` annotations (`render:lane=...` previews, `physical:PROOF_TITLE_CHARS` title comparison prefix).                  |
| BLK-P1-SHR | composite clean-session gate       | The unhandled-5xx marker and rejector were private string copies in the composite kernel.                                                                       | Single exported `SERVER_ERROR_MISSING_EVIDENCE` / `SERVER_ERROR_REJECTED_BY` in `script-replay.ts`, imported by `composite-script.ts`.                        |

## Deferred

- BLK-P1-F9 (preserve per-attempt failure evidence on composite confirmation, `confirmedBy: 'composite_receipt'`):
  the attempt rewrite (`oraclePassed: true`, `failures: []`, `rejectedBy: null`) is pinned by
  `tests/arch-w4a3-final-runners-demotion.test.ts` (W4-A3.4), which is leased to another stream; it needs that test in
  lease plus a production reader for the new field (`agent-script-proof*.ts`).
- `src/server/verify/script/verify-runner.ts` still spells the marker literally: its declaration AST fingerprint is pinned
  by the W4 path-move ledger, so importing the shared constants there needs a `Ledger-refresh:` commit.
