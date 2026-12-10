# C51-W0: RFC-4180 schema-equal text export + owner corroboration channel (audit ID ledger)

- Date: 2026-12-09
- Branch: `agents/c51-w0-text-export`
- Scope: `src/server/kernel/support/text-export-evidence.ts`, `src/server/kernel/invariants/baseline-disclosure.ts`,
  `src/server/composite-receipt.ts` (all kernel).
- Framing: defensive verification QA for Council #51 Move 2. Structured-text cross-tenant export evidence is bound to
  record schemas and attested principals, never to error/noise wordlists. Clean twins stay at `0` FP.

## Audit IDs

| ID        | Surface                                       | Defect                                                                                                                        | Guard                                                                                                                                                                                                                                                                           |
| --------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C51-M2-01 | `text-export-evidence.ts` record parsing      | Text-export admission used error/noise-key wordlists and unregistered record-count / line caps.                               | RFC-4180 / strict-KV / XML schema-bound records with exact header tuple / key-set equality against the own-tenant baseline. Pins: `tests/text-export-schema-equality.test.ts`, `tests/v8-kernel-csv-and-actor-cont.test.ts`.                                                    |
| C51-M2-02 | `text-export-evidence.ts` owner corroboration | Without the wordlist, a same-header soft-200 denial row could pass as foreign records.                                        | Every terminal record needs a byte-exact readback by a same-role foreign owner that never presents the attacker's wire or query credential. Pins: `kcsv-foreign-path-{lower-role-owner-denial-row,same-role-owner-url-replay-denial-row}-fp`.                                   |
| C51-M2-03 | `composite-receipt.ts` corroboration channel  | Owner corroboration could not be satisfied: a foreign persona inside a chain hop is (correctly) an attacker-origin violation. | `terminalImpact.textExportCorroborationExchangeIds` is a separate channel. Ids that overlap other citations, repeat, are missing, are unsigned, or are not clean 2xx reads fail closed (`transcript_integrity`). Pin: `kcsv-foreign-path-text-export-baseline-differential-tp`. |
