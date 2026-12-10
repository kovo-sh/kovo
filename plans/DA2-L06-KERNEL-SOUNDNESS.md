# DA2-L06: Deep Audit R2 L06 kernel soundness (audit ID ledger)

- Date: 2026-12-09
- Scope: `src/server/kernel/invariants/crypto-forgery.ts`, `src/server/kernel/invariants/state-witness.ts`,
  `src/server/kernel/oracles/auth-state-machine.ts`.
- Framing: defensive verification-kernel QA. Tightening only: no previously rejected input can now confirm.

## Audit IDs

| ID          | Surface                              | Defect                                                                                                                                                                            | Guard / status                                                                                                                                                                                |
| ----------- | ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DA2-L06-P01 | `isReadbackBoundToTarget`            | `DYNAMIC_ID_SEG_RE` missed digit-leading hyphenated UUIDs / ULIDs, so a readback on a sibling entity (`/projects/<uuid-b>`) bound to a mutation of `/projects/<uuid-a>`.          | Landed. Regex deleted; an ID conflict is any concrete-value mismatch at a segment position `routeFamily` itself normalized to `:id` (raw and family segments aligned index-for-index).        |
| DA2-L06-P02 | `selectVerifiedPostMutationReadback` | A readback with no pre-probe baseline is not zero-delta, so it is accepted as a non-zero persisted delta; the readback is also never required to be bound to the terminal target. | OPEN — needs a human verdict-policy call (see Residual).                                                                                                                                      |
| DA2-L06-P03 | `auth_state_machine` chronology      | Control N was only required to precede readback R, so a single-use transition's own post-transition denial (`B -> T -> N -> R`) served as its negative control.                   | Landed. Strict `B < N < T < R` (`control_not_before_transition`) and zero non-denied exchange between N and T (`control_transition_gap`); both host-resuppliable (`F`) in the reject lattice. |
| DA2-L06-P14 | readback route-key canonicalization  | Query-pair sort used locale-sensitive `localeCompare` (host-locale / ICU dependent ordering).                                                                                     | Landed. Deterministic code-unit `codepointCmp` in `crypto-forgery.ts` and `state-witness.ts`.                                                                                                 |
| DA2-L06-R01 | `isReadbackBoundToTarget` dot segments | A `.` / `..` segment (raw or `%2e`/`%2f`/`%5c`-encoded) after the target `:id` slot re-targeted the readback to a sibling while the family overlap still matched. | Landed in R3-05 review. Any dot segment in either path is an ID conflict (fail closed). |

## Pins

- `tests/kernel-readback-id-slot-and-auth-control-order.test.ts`: P01 (UUID + ULID sibling readbacks reject; same-ID / own-child twins bind)
  and P03 (`B -> T -> N -> R`, `N -> B -> T -> R`, recon gap reject; strict `B -> N -> T -> R` twin confirms).
  Both pins fail on the pre-fix kernel.

## Residual (DA2-L06-P02)

Requiring `{ kind: 'bracketed', baselineFp, rbFp }` (`baselineFp !== rbFp`) plus target binding in
`selectVerifiedPostMutationReadback` was prototyped and closes the counterexample, but flips ~20 existing pins across
13 test files: 3 parity-corpus TP losses (`kpv2-csv-foreign-tenant-readback-tp`, `nextjs-action-flight-denial-tp`,
`nextjs-action-redirect-denial-tp`), the mk-c0 fuzzer TP matrix, path-parity, econ / NX-C2 / OOB-SSRF TPs, and
FP stage-signature drift (`dag_topology` -> `terminal_impact`). Each requirement alone (bracketing only: 20 failing;
binding only: 15) is similarly broad; accepting a host-proven in-chain created entity as an absence->presence bracket
(`isReadbackOfNewlyCreatedEntity`, as the hydrate path already does) recovers only 2. Landing it needs a decision:
re-seed those TP fixtures with host baselines, or accept the TP loss with `Verdict-flip:` trailers.

## Independent R3-05 review (claude-opus-5-5)

- P01 / P03 / P14 verified as tightening only: on a family-equal overlap every non-`:id` segment is already literal-equal, so
  the new `:id`-slot comparison rejects a superset of the old `DYNAMIC_ID_SEG_RE` conflicts; P03 adds two reject-only checks.
- Fixed in review (pre-existing, same function): `isReadbackBoundToTarget` bound a readback whose path re-targets past the
  target `:id` slot via a `.` / `..` segment (raw, `%2e%2e`, `..%2f`), e.g. `/projects/<A>/../<B>` to target
  `/projects/<A>`. Any dot segment now fails closed. Pinned in `tests/kernel-readback-id-slot-and-auth-control-order.test.ts`.
- Reviewer pin: `tests/parity/corpus/r3-05-da2-k1-auth-control-post-transition-fp.json` (post-transition control,
  pre-baseline control, shared-seq control, recon gap; strict-order TP twin).
- OPEN residual (out of this lease): `victim-setup-idor.ts` mutating-readback binding accepts a readback whose path merely
  contains the minted target id token (`entryContainsTokenInNonCredTarget`), so `/notes/<minted>/%2e%2e/<sibling>` still
  binds and a 2-persona victim-setup write IDOR variant confirms through the composite path. Needs the same dot-segment
  fail-closed rule there (plus its remaining `localeCompare` query sort).
