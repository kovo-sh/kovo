# Kernel XML tokenizer unification (audit ID ledger)

- Date: 2026-12-10
- Branch: `agents/bl3-k5-xml-tokenizer-unify`
- Scope: confirmation-kernel `kernel/wire-leaves.ts` (xml body decoder) and `core/http/xml-wire-codec.ts` (now kernel
  via the call graph), plus the verify-side record projection consumer `verify/inline/xml-response-projection.ts`.
- Framing: defensive verification-kernel QA (control vs. variant, clean-twin `0` FP). Pins live in
  `tests/xml-wire-codec.test.ts` and `tests/kernel-wire-leaves-and-impact-oracles.test.ts`.

## Audit IDs

| ID             | Oracle / seam                                                       | Defect                                                                                                                                                                                                                                                                                                                                                                            | Clean-twin guard kept                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| -------------- | ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BL-AUDIT-R2-C3 | XML wire decoding (kernel wire leaves vs. verify record projection) | Two hand-rolled tokenizers drifted: the kernel leaf walk skipped a DOCTYPE internal subset and kept undeclared `&name;` references (and bare `&`) as literal leaf text, accepted unquoted-adjacent / duplicate attributes and non-name characters, while the record projection rejected the same document — so the kernel and the verifier saw different values for one exchange. | One fail-closed `tokenizeXml` primitive in `core/http/xml-wire-codec.ts` backs both views: internal subsets, late / repeated DOCTYPEs, undeclared / invalid character references, duplicate / unseparated / `<`-bearing attributes fail closed in both (record `null`, leaves `opaque` with zero leaves); each clean twin projects identically. Kernel depth ceiling still truncates (`truncated: true`), record projection budgets still yield `null`. |

## Review

R3-05 independent review (`claude-opus-5-5`): the stricter tokenizer turned refused declared-XML controls into
non-truncated `opaque` (zero leaves), so `privateWireLeaves` lost its path-absence guard and confirmed a per-request
value as victim-private (header_contract CORS; same shape in the temporal-revocation downgrade control). Fixed in
`extractWireLeafSet`: declared XML that no decoder accepts reports `truncated`. Pinned by
`tests/parity/corpus/c23-fp-cors-xml-anon-control-tokenizer-refused.json`. Open (pre-existing, not widened here):
other declared formats (e.g. JSON) that fail their decoder are still non-truncated `opaque`.
