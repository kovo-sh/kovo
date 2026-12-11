# BLK-P1: baseline-disclosure reflection soundness + unread key-set diff deletion (audit ID ledger)

- Date: 2026-12-10
- Branch: `agents/blk-p1-baseline-disc-cleanup` (BL-AUDIT-KERNEL Wave 0, R3-05; `DECISION: BL-AUDIT-KERNEL -> c`)
- Scope: `src/server/kernel/invariants/baseline-disclosure.ts` (kernel), `tests/v9-formal-microkernel.test.ts`.
- Framing: defensive verification QA. Every change only adds rejections; clean twins stay at `0` FP.

## Audit IDs

| ID        | Surface                                | Defect                                                                                                      | Guard                                                                                                                                            |
| --------- | -------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| BLK-P1-01 | `diffDisclosureKeySets` / `keySetDiff` | Unread explanatory key-set + entropy diff computed on the verdict hot path (~140 LOC, unregistered caps).   | Deleted with its helpers and the `keySetDiff` verdict field; no `src/` or `worker/` reader.                                                      |
| BLK-P1-02 | reflection scan (request tokens)       | Raw `requestBody` (form / JSON without `requestJson`) and request header / cookie values were not stripped. | Shared `extractWireLeafSet` over body + headers; header tokens always stripped; truncated extraction fails closed. Pin: `v9-formal-microkernel`. |
| BLK-P1-03 | `hasSubstantiveJsonRecords`            | A boolean or empty sensitive-named key (`{ private: true }`) disabled request-path token stripping.         | Sensitive keys count only with substantive content. Pin: `v9-formal-microkernel` boolean-flag FP + substantive TP twin.                          |
| BLK-P1-04 | terminal tenant markers                | Terminal markers were read from denied / error batch entries (`skipDenied` not passed).                     | `extractTenantMarkers(..., skipDenied = true)`, matching the upstream scan. Pin: denied batch FP + served batch TP twin.                         |
| BLK-P1-05 | `isReadOnlyDirectoryOrMetadataImpact`  | `ELEVATED_ROLE_OUTCOME_RE` role-name wordlist exempted echoed owner/admin writes from the read-only veto.   | Wordlist removed; role mutations are admitted only via a host-corroborated readback delta. Pin: echoed role directory PATCH FP.                  |

## R3-05 review follow-up

| ID        | Surface                                | Defect                                                                                                                                                                                        | Guard                                                                                                                                                                            |
| --------- | -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BLK-P1-06 | own-tenant-only / reflected veto scope | BLK-P1-04 also dropped denied rows from the `ownTenantOnly` veto scope: a denied own-tenant row next to an unattributed served row lifted the veto and admitted an upstream directory marker. | Veto scope keeps every marker (as on base); only served markers feed positive foreign evidence. Pin: `blk-p1-r305-denied-own-tenant-row-upstream-foreign-fp` + microkernel twin. |
| BLK-P1-07 | reflection scan truncation             | BLK-P1-02's truncated request extraction only forced path-token stripping: a request body that exhausts the shared leaf budget before a reflected value left that echoed value unstripped, admitting it as non-reflected foreign evidence (base stripped it). | A truncated request extraction yields no non-reflected terminal markers (fail closed; reflected-only veto). Pin: `blk-p1-r305b-padded-body-reflected-tenant-fp`.                 |
