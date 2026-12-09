# Shift-Left R2 #9: SQLite contention, kill-switch torn state, late-OOB custody, fingerprint drift (audit ID ledger)

- Date: 2026-12-08
- Stream: `fix-sl2-sqlite-killswitch-oob`
- Scope: storage busy budget + transaction routing, kill-switch state durability, late-OOB promotion custody,
  OOB parity pin, and host-only causal fingerprints. Zero `scripts/kernel-manifest.json` edits; the only kernel
  file touched is `src/server/verify-claims.ts` (SL2-05, isolated in its own commit).
- Framing: defensive verification QA (control vs. variant, clean-twin `0` FP).

## Audit IDs

| ID | Seam | Defect | Guard |
|----|------|--------|-------|
| SL-SQL-02 | `storage/db-context.ts` `withBusyRetry`, `store-session-core.ts` per-item fallback | Busy retries stacked several full `busy_timeout` waits, BUSY was classified by message text, and the per-item fallback kept hammering every queued item after the first BUSY. | One overall busy deadline per call, numeric `errcode & 0xff === 5` classification, break-and-requeue on first BUSY (`tests/sqlite-busy-budget.test.ts`). |
| SL-KS-04 | `kill-switch.ts` state file | State writes were not fsynced (torn file after crash) and a corrupt state file read as untripped (fail open). | fsync temp file + parent dir; unparseable / invalid state trips `state_unreadable`; `ENOENT` stays untripped (`tests/kill-switch-torn-file.test.ts`). |
| SL-TX-05 | `frontier-store.ts`, `kill-switch.ts` transactions | Raw `BEGIN`/`COMMIT`/`ROLLBACK` beside the shared `DbContext` primitive (no savepoint nesting, no busy budget). | Routed through `DbContext.write`; arch check in `tests/arch-suite-store-db-repos-and-maintenance.test.ts`. |
| SL2-01 | `verify/inline/exec-verify.ts` → `exec-verify-oob.ts` | The `evaluateOobCustody` boundary verdict never reached late-OOB promotion, so every late promotion was silently dropped. | Boundary verdict threaded through; valid promotions stamp `custodyBoundary`, blind-only events emit a typed rejection (`tests/exec-verify-oob-promotion.test.ts`). |
| SL2-03 | `tests/kernel-parity-pin.test.ts` | OOB parity pin was vacuous: OOB events not forwarded, clean-twin TP variants unchecked, failureCode outside the signature, unpinned cases tolerated. | Events forwarded, TP variants must confirm, failureCode in signature, `unpinned.length > 0` fails. |
| SL2-05 | `verify-claims.ts` `causalFingerprints` | `impact` fingerprints folded worker-supplied `oracleEvents` into the expectation, so identical host transcripts drifted across attempts. | Fingerprint built from host-derived fields only (`tests/verify-claims-fingerprint.test.ts`). |
