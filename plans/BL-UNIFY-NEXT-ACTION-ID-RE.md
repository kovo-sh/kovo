# BL-UNIFY-NEXT-ACTION-ID-RE

Bitter-lesson kernel cleanup (`bl-w6-k3`, R3-05 `--allow-kernel --kernel-review`).

## Failure class

Four sites hand-maintained four Next.js Server Action id grammars:

| Site                                     | Old grammar              | Drift                                   |
| ---------------------------------------- | ------------------------ | --------------------------------------- |
| `protocol/codecs/next-action.ts` header  | `[0-9a-z_-]{1,128}`      | minted non-hex keys egress rejects      |
| `protocol/codecs/next-action.ts` no-JS   | `$ACTION_ID_` + hex{8,128} | minted short-hex keys egress rejects  |
| `protocol/wire-target.ts`                | hex{40} \| hex{42}       | (the egress truth)                      |
| `engine/probing-helpers.ts`              | hex{40,42}               | admitted 41-hex ids egress rejects      |

## Change

- `core/http/next-flight.ts` exports the one canonical `NEXT_ACTION_ID_RE` (`40-hex`, optional `2-hex` build tag),
  next to `extractNextActionHeader`.
- The codec (header and no-JS `$ACTION_ID_<id>` field), `stripSyntheticOperationFragment`, and `isHexActionId` all
  use it; the three duplicated regexes are deleted. No new kernel files.
- Net verdict effect: the codec now decodes a non-canonical id as plain REST instead of minting a
  `next-action:<id>` key that the wire-target would refuse, so no codec-minted key can be malformed at egress.

## Evidence

- `tests/next-action-id-grammar-agreement.test.ts` (`<1s`): 40/41/42/43-hex, upper-case, short-hex, and `abc_def`
  rows through header codec, no-JS field codec, wire-target splitter, and `isHexActionId` must agree with the
  canonical regex; it fails on the pre-change tree (41-hex admitted by the old header grammar).
- Synthetic unit fixtures carrying dummy non-hex ids were moved to canonical 40-hex ids; parity corpus is
  untouched (`tests/kernel-parity-pin.test.ts` green incl. the FP stage/rejecter signature pin).
