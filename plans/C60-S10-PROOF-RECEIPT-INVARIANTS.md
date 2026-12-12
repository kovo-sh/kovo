# C60 S10: proof-receipt and oracle-invariants held P1s

Fixes: `C60-S10-PROOF-RECEIPT-INVARIANTS`. Parent: `C60-TYPED-KERNEL-EVIDENCE-VIEW` (S1d adapters
`C60-S1D-EVIDENCE-VIEW-ADAPTERS`, S8a seal boundary `C60-S8A-HOST-FACT-SEAL-BOUNDARY`, S9 pattern
`C60-S9-COMPOSITE-MONOLITHS`). Wave 2 priority hotspot: `src/server/proof-receipt.ts` and `src/server/oracle-invariants.ts`.

The coordinator brief cited for the six held P1s (`scratch/bug-hunt/0e9146e52/coordinator-brief.md`) is not in this
tree. Each class below was located from the stream's own class descriptions and pinned by a case that the pre-S10 kernel
accepts.

## Landed

| ID        | File                   | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------- | ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C60-S10-1 | `proof-receipt.ts`     | n10 bounded walk. `collectCaseSensitiveBodyEntries` dropped any array element past index 16 and any leaf deeper than 4, with no signal. That one walk feeds both a credit and a veto. Credit: the control/probe diff (`diffRequestParams`) and arm identity (`timingArmIdentityOf`) behind timing, redirect and evaluated-expression controls, where a hidden second difference read as "exactly one differing parameter". Veto: the anti-CSRF body-token scan (`csrfBodyTokenGuard`), where a token past the prefix read as absent. The walk is now unpruned up to the registered `KERNEL_JSON_WALK_MAX_DEPTH` / `KERNEL_JSON_WALK_MAX_NODES`. A cut walk marks the arm unreadable: two arm-unique keys mean it differs from every other arm in at least two parameters, so it binds nothing, and the CSRF scan vetoes it. |
| C60-S10-2 | `proof-receipt.ts`     | n11 duplicate key. A repeated query / form / JSON key, or two leaf paths that spell the same key, used to fold last-wins in `extractRequestParamMap`, so a first-wins server's reading was invisible. That arm is now unreadable, with the same fail-closed effect as C60-S10-1. `extractRequestParamValue` already rejected repeated query and form keys; it now also rejects a repeated JSON key (`repeatsJsonKey`).                                                                                                                                                                                                                                                                                                                                                                                                      |
| C60-S10-3 | `proof-receipt.ts`     | n13 control-to-probe binding. `requestBodyOfEntry` preferred the folded `requestJson` over the unfolded wire text, so a control/probe pair could bind on identical folded objects while the recorded wire bodies differed in a second field. It now reads `stepRequestBody` first (raw `requestBody`, BH67), then the host carrier. A body the kernel cannot read (lossy JSON, an unframed carrier) is `null` and never empty: `extractRequestParamValue` yields no single hit, and the param map marks the arm unreadable.                                                                                                                                                                                                                                                                                                 |
| C60-S10-4 | `oracle-invariants.ts` | n4 fail-open. `checkCitedWindowCompleteness` dropped any anchor without host order, and returned `complete: true` when no window could be placed. With two or more anchors where one has neither host order nor a host interval, the window is now unplaced: every uncited write that a host interval does not prove to be outside the window is flagged.                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| C60-S10-5 | `oracle-invariants.ts` | n5 confounder exemption. `stepSeqOf` compared a step's own `seq` against other steps' transcript positions, so in a mixed transcript an unsequenced write between two sequenced anchors was placed outside `(100, 105)` and exempted. `seqDomainOf` now uses one order domain per transcript: own `seq` when every step has one, otherwise transcript order for every step (a step outside the transcript is then unplaced). This applies to both `checkCitedWindowCompleteness` and `citedWriteConfounds`.                                                                                                                                                                                                                                                                                                                 |
| C60-S10-6 | `oracle-invariants.ts` | Promoted `:958` walk cap. `collectNumericFieldValues` stopped after 24 values, 32 array rows or depth 5. A catalog listing more prices lost the matching row, so a catalog-authoritative price echo credited as mass assignment. The walk now reads every row up to the registered ceilings. `collectCatalogPrices` returns `null` when the walk is cut: the catalog is unknown, and every price echo stays suppressed. Also removes an unreachable duplicate `protectedFields.length === 0 && !oracleDeclared` branch in `assessMassAssignmentImpact`.                                                                                                                                                                                                                                                                     |

## EvidenceView migration: blocked (both files stay pending)

The firewall debt in both files drops from 97 findings to 86 (pending total 1208 -> 1197). Both files stay in
`scripts/evidence-view-pending.json`, for the same reason S9 left `composite-receipt.ts` pending:

- The remaining findings are reads of `requestJson` / `requestBody` (plus `seq` in `stepSeqOf`, `winStep` and `hydrated`).
  The sealed view never decodes a body that custody kept only pre-parsed (`pre_parsed_lossy`), and most transcripts and
  corpus fixtures carry only `requestJson`. A view-only request plane therefore drops TPs across the impact, mass
  assignment, webhook and boolean paths.
- The lease bars new `src/` files, and both monoliths sit at their `scripts/size-baseline.json` ceilings, so there is no
  room for an adapter layer.
- Routing each raw read through a pending helper would empty the firewall list without migrating anything.

Follow-up: an S1d-style seal adapter that admits `ImpactStep` / `ReceiptTranscriptEntry` with an explicit pre-parsed
plane (lossy, veto-only), so a raw-text view and the folded record can coexist. Then move the request-plane readers
(`entryHasVaultScrubbedRequestPlane`, `stepCarries`, `hostRequestDebitOf`, `inlineWebhookSignature`,
`collectRequestWrittenFields`, `requestJsonKeySignature`, ...) onto `view.rawBodyText` / `view.walkPayload`, and prune
both files with `--write-pending`.

## Guards

- `tests/kernel-c60-s10-proof-receipt-invariants.test.ts` (< 1s): one test per class. Every FP case fails on the pre-S10
  kernel; every clean twin (token-less form CSRF, single-difference diff, consistent wire body, placed window, fully
  sequenced window, owner-field mass assignment past a full catalog walk) stays confirmed or green.
- `tests/parity/corpus/r305-c60-s10-receipt-invariant-walk-and-control-fp.json` plus its pin signature: a cookie CSRF
  form whose synchronizer key repeats (the first value carries the token, the last is empty). The production envelope
  (`agentScriptReceipt`) confirmed it before S10. It must now reject via `not read whole`.
