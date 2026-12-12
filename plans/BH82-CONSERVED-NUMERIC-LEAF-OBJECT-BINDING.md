# BH82 bug hunt: conserved-balance numeric fields bind to their parent object (audit ID ledger)

- Date: 2026-12-11
- Scope: confirmation-kernel numeric field selection for `conserved_balance` in `src/server/proof-receipt.ts`
  (`extractNumericFields`, its readers `sharedConservedField` / `numericFieldFrom`). No reject codes change.
- Framing: defensive verification-kernel QA. A conserved_balance proof compares one field on one object before and
  after a host race burst, and against the serial control. Pre and post must measure the same field on the same object
  (`0` FP on clean twins).

## Audit IDs

| ID                               | Fingerprint                                                                | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| -------------------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH82-NUMERIC-LEAF-OBJECT-UNBOUND | `src/server/proof-receipt.ts:extractNumericFields:readback-object-unbound` | `extractNumericFields` also stored every nested numeric leaf under its bare key, and the first parent walked won it. `sharedConservedField` ranks a changed field above an unchanged one and then prefers the shorter name, so the bare alias beat the full path. On a correctly serialized wallet, the baseline `{hold:null, wallet:{balance:100}}` gave bare `balance` 100 (from `wallet`), and the post-burst read `{hold:{balance:-3}, wallet:{balance:97}}` gave bare `balance` -3 (from `hold`, walked first). The serial reads resolved the bare alias to `wallet` again (97 -> 96, exact debit), so `negative_balance` confirmed although no balance went negative. | Numeric fields are keyed only by their full JSON path, so every candidate, and the serial-control lookups of the selected field, measure the same field on the same object. The case-insensitive fallback in `numericFieldFrom` is gone too: a serial read resolves the selected field by exact path or fails closed with `Serial control readback is missing numeric field`. Flat top-level readbacks are unchanged (their full path is the bare key). |

Pins (the rejecting pin confirms on main and rejects after the fix, next to a confirming clean twin):

- Corpus `bh82-conserved-balance-sibling-leaf-object-swap-fp` (nullable `hold` sibling walked before `wallet`, clean
  serialized debits). The kernel-parity-pin harness does not stamp `raceBatchId`, so every conserved_balance FP rejects
  there regardless. The discriminating replay is `tests/proof-receipt-conserved-balance-numeric-leaf-binding.test.ts`,
  which loads the corpus case through `buildProofReceipt` + `verifyReceipt` with host stamping (op, `raceBatchId`,
  host windows, host carrier). It also covers the mirrored walk order and a sibling present only in the baseline.
- Clean twins: corpus `bh82-conserved-balance-sibling-leaf-under-debit-tp` (same shape, a genuine `under_debit` on
  `wallet.balance`, replayed by path-parity's host-stamped harness), and a flat top-level `balance` under-debit in the
  unit test.

## R3-05 review (round 1: BLOCK, fixed)

- The independent reviewer found a key-path collision. Paths joined segments with an unescaped `.`, so a literal key
  `"wallet.balance"` and the nested `wallet:{balance}` spelled the same path. With the literal null in the baseline and
  numeric (walked first) after the burst, pre and post bound different members and `negative_balance` confirmed on a
  clean server. Main rejected that shape only because the bare alias hid the collision.
- Guard: each key segment is escaped (`\` and `.`) before joining (`numericPathSegment`), so the path encoding is
  injective within one read and across reads. Ordinary paths keep their readable `a.b` form. A literal dotted key read
  consistently is still its own conserved field (clean twin in the unit test).
- Pins: corpus `r305-bh82-dotted-literal-key-path-collision-fp` (regression guard for the collision, rejects on main
  and after the fix, confirms on the round-1 patch) and `r305-bh82-deep-sibling-leaf-object-swap-fp` (deeper nesting of
  the original shape, confirms on main, rejects after the fix). The unit test also covers the cross-read collision
  (nested field in the baseline, only the literal dotted key after the burst).
- Out of scope (pre-existing, reviewer note): `findCapValue` takes the first cap-like leaf from any object, so the cap
  is not bound to the conserved field's parent. The reviewer found no clean-server FP (the serial cap check rejects),
  but an unrelated sibling cap can turn a genuine debit into the increasing branch and lose a TP. Ticket separately.

## R3-05 review (round 2: APPROVE)

- The reviewer confirmed that the escape is injective (escaping `\` as well as `.` is required; a dot-only escape
  collides) and that the leaf `split('.').pop()` classification is unchanged from main, because no field regex matches
  a backslash. Pin: corpus `r305b-bh82-backslash-key-escape-collision-fp` (a key ending in a backslash next to a
  literal dotted key; rejects on main and after the fix).
- Display note: `balanceField` / `capField` evidence and reason strings show the escaped path (`wallet\.balance`) only
  when a key itself contains `.` or `\`. No consumer parses them back into segments.

## R3-05 review (round 3: APPROVE)

- Independent re-audit of the full `proof-receipt.ts` hunk: removing the bare-key aliases and the case-insensitive serial
  fallback only drops candidates or lookups (every alias value was already some full-path value), and leaf
  classification (`split('.').pop()`) is unchanged under escaping. No new accept path, reject code, or optional seam
  member.
- Pin: corpus `r305c-bh82-serial-case-variant-field-fp` (the selected field is static across the burst, and the serial
  readbacks carry only a case-variant member that the serial debit moves). On the base kernel the case-insensitive
  serial lookup measured that other member and confirmed `under_debit`. After the fix it rejects with
  `Serial control readback is missing numeric field`.
