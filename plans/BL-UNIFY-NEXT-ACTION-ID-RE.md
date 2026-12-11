# BL-UNIFY-NEXT-ACTION-ID-RE

Bitter-lesson kernel cleanup (`bl-w6-k3`, R3-05 `--allow-kernel --kernel-review`).

## Failure class

Four sites hand-maintained four Next.js Server Action id grammars:

| Site                                    | Old grammar                | Drift                                |
| --------------------------------------- | -------------------------- | ------------------------------------ |
| `protocol/codecs/next-action.ts` header | `[0-9a-z_-]{1,128}`        | minted non-hex keys egress rejects   |
| `protocol/codecs/next-action.ts` no-JS  | `$ACTION_ID_` + hex{8,128} | minted short-hex keys egress rejects |
| `protocol/wire-target.ts`               | hex{40} \| hex{42}         | (the egress truth)                   |
| `engine/probing-helpers.ts`             | hex{40,42}                 | admitted 41-hex ids egress rejects   |

## Change

- `core/http/next-flight.ts` exports the one canonical `NEXT_ACTION_ID_RE` (`40-hex`, optional `2-hex` build tag),
  next to `extractNextActionHeader`.
- Egress sites (`stripSyntheticOperationFragment`, `isHexActionId`) use it; their duplicated regexes are deleted.
  No new kernel files.
- R3-05 review correction: the codec keeps a broader *recognition* grammar for claimed ids (identity, not egress).
  Narrowing it to `NEXT_ACTION_ID_RE` decoded non-canonical claimed ids as plain REST, whose operation key carries no
  action id, so two distinct claimed actions on one URL aliased and three c23 FP pins confirmed
  (`next-action-anon-control-other-action-id`, two multipart boundary-smuggling variants). Egress ⊆ codec is the
  invariant: every canonical id decodes to the key the wire-target splits.
- R3-05 review hardening: every `$ACTION_ID_` multipart field counts toward no-JS ambiguity before grammar is checked
  (server resolves last-wins), so a malformed second id never lets the form be attributed to the canonical one.

## Evidence

- `tests/next-action-id-grammar-agreement.test.ts` (`<1s`): egress sites agree on 40/41/42/43-hex, upper-case,
  short-hex, and `abc_def` rows; canonical ids decode at both codec paths to the wire-target key; distinct
  non-canonical claimed ids never alias; a second `$ACTION_ID_` field keeps a no-JS form ambiguous.
- `tests/parity/corpus/r305-c23-fp-next-action-nojs-ambiguous-action-id.json`: R3-05 reviewer near-miss pin.
- Synthetic unit fixtures carrying dummy non-hex ids were moved to canonical 40-hex ids; parity corpus pins
  stay green (`tests/kernel-parity-pin.test.ts` green incl. the FP stage/rejecter signature pin).
