# C53-W2-K5B-R305-TRIAD

Council #53 Move 6 (R3-05 atomic triad seal): `scripts/kernel-manifest.json` fresh, reject lattice total, kernel suites
green after C53-W1-K5a (`src/server/protocol/codecs/graphql-ws.ts`).

## Seal status (verified at 72514fde6)

- Manifest: `gen-kernel-manifest.ts --write` is a no-op; `--check` PASS (120 kernel files, graphql-ws captured by K5a).
- graphql-ws emits no reject codes (`denialReason` is a wire-outcome tag consumed by `typed-outcome`, not a lattice code).
- `tests/verification-lead-lattice-and-admission.test.ts` AST totality: 0 unclassified; kernel fuzz, sys-contract
  canary and wordlist guard green; `tsc` clean.

## Open gap: runtime-composed reject codes escape AST totality

The totality extractor reads literal arguments of reject helpers and string-valued snake_case keys. Two oracle families
compose the emitted `rejectedBy` at runtime, so the code that reaches `classifyKernelRejectCode` /
`isKernelRefutation` is never the literal the test checks:

| Site                                                       | Emitted shape                                               | Emitted codes | Classified                                                  |
| ---------------------------------------------------------- | ----------------------------------------------------------- | ------------- | ----------------------------------------------------------- |
| `kernel/oracles/anti-abuse-parity.ts` `rej`                | `anti_abuse_<suffix>`                                       | 30            | 1 (`anti_abuse_custody_unbound`, hand-patched in 664e6b517) |
| `kernel/oracles/protocol-state-helpers.ts` `rejectVerdict` | `<oracleId>_<code>` over 6 `*_REJECTS` tables               | 100           | 0                                                           |
| `verify/adjudicator/v11-claim-adjudicator.ts`              | `anti_abuse_exchange_unrecorded` (outside `kernel/oracles`) | 1             | 0                                                           |

`*_REJECTS` values are `[need, reason]` tuples, so 17 protocol-state codes are unclassified even as bare suffixes
(mass-premise writer/restricted premise codes, race overlap/timing codes, mass class/path codes, `rotation_not_fresh`,
`unknown_oracle`).

Runtime effect today (fail-closed, 0-FP intact): every such code falls to `'refuted'`, a hard drop, so no lead is
admitted and no verdict is confirmed. It is still wrong in two places:

- `retest-prove-script.ts`: `isKernelRefutation` is false for every composed code, so a protocol-state or anti-abuse
  retest can never settle `fixed` (always `retest_rejected_unclassified`).
- `prove-next-move.ts`: composed codes whose bare class is `integrity`, `glue`, `flash_suppliable` or
  `taxonomy_unclassified` (e.g. `jwt_oauth_bypass_unknown_tamper_kind`) get `refuted` next-move advice.

## Proposed systemic fix (needs a lease beyond lattice + manifest, plus R3-05 review)

1. Kernel: export each composing oracle's emitted-code table and prefix as values, so the emitted code set is
   enumerable instead of being re-derived from literals.
2. Lattice: classify the emitted (prefixed) form from those exports in a single place. Delete the hand-kept
   `anti_abuse_custody_unbound` double spelling. Make an explicit call on the 17 bare-unclassified codes
   (premise codes may be `premise_gap`; race overlap/timing codes may be `flash_suppliable`).
3. Guard: extend the totality test to enumerate emitted codes (table keys plus runtime prefixes), not only literals.
4. Review: flipping ~100 codes from unclassified to classified-`refuted` lets their retests settle `fixed`. That is a
   behaviour change on the retest verdict path and needs the independent R3-05 reviewer plus a rejecting
   clean_twin_negative_control pin before merge.
