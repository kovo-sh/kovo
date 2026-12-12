# Tenancy anchor visibility: pre-probe wire controls before the lexical audience read

- Date: 2026-12-11
- Branch: `agents/fix-tenancy-visibility-wire-control-over-draft-wordlist`
- Scope: confirmation-kernel `tenancy-canary.ts` (anchor veto ordering + wiring), `tenancy-visibility.ts` (lexical
  fallback), new sibling `tenancy-visibility-wire-control.ts` (wire attestation).
- Framing: defensive verification-kernel QA (control vs. variant, clean-twin `0` FP). Pins live in
  `tests/kernel-tenancy-visibility-wire-control.test.ts` and the parity corpus.

## Audit IDs

| ID                              | Oracle / seam                                                 | Defect                                                                                                                                                                                                                                                                                                                                                    | Clean-twin guard kept                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TENANCY-VISIBILITY-WIRE-CONTROL | `tenancy_canary` anchor `victim_anchor_public_or_shared` veto | Anchor privacy was decided only by a lexical read: any visibility value outside `PRIVATE_VALUE_RE` (e.g. `draft`, `review`, `pending`, `unpublished`) read as public / shared, killing reproduced cross-tenant draft reads after live reproduction, and the veto ran before the probe-denial checks so a denied probe was misreported as a public anchor. | (1) Pre-probe wire controls decide first: only a credential-free anon `401/403` AND the attacker itself (probe persona + exact probe credentials) denied `403/404` on the probe's concrete target, strictly inside `(anchor, probe)`, with a request differing in non-credential headers / body, no non-owner success on that target, no victim-tenant committed mutation between the controls and the probe, and an anchor that never names the attacker, refute the anchor's enum audience values under affirmative visibility keys. Booleans, public-ish tokens, share / grant keys, explicit share mutations and share path segments always keep the veto. (2) Without such controls the lexical read decides unchanged: no English audience wordlist ever reads a value as private (`TENANCY-VISIBILITY-NO-AUDIENCE-WORDLIST`). (3) The veto runs after the probe-denial checks (reject-code only, never a new confirmation). Clean twins (pre-probe 2xx, public markers with no pre-probe denial, controls only after the probe) still reject `victim_anchor_public_or_shared`. |

## Pins

- `tests/kernel-tenancy-visibility-wire-control.test.ts`: unpublished anchors confirm with pre-probe attacker 403 + anon
  401/403 (never via a wordlist fallback); genuinely public anchors (pre-probe 2xx), public-marked anchors without a pre-probe denial,
  public-ish / boolean / share / attacker-naming audiences, degraded self-controls, identical requests, and an intervening
  victim mutation all reject `victim_anchor_public_or_shared`.
- `r305-tenancy-visibility-public-no-control-fp`: anon + attacker-self denials recorded only after the probe never lift
  the lexical veto (confirms when the `(anchor, probe)` window bound is dropped).
- `r305-tenancy-visibility-wire-method-override-self-control-fp` (R3-05 review): a method-override (write-verb) attacker
  self-control never refutes an authenticated-wide audience; any named-tenant committed mutation between the controls and
  the probe (victim, attacker, or third) voids the wire attestation.

## Follow-up: TENANCY-VISIBILITY-NO-AUDIENCE-WORDLIST (post-merge review `pmr-f2a0102aa030`, seam rule R2)

- Defect: the lexical fallback carried `UNPUBLISHED_VALUE_RE`, an English list of draft / review / pending /
  unpublished audience values that overrode `visibilityValueIsPublic`, `objectHasShareKey` and
  `responseNodeHasShare`. With no wire evidence it lifted the `victim_anchor_public_or_shared` veto and so confirmed
  cross-tenant reads on vocabulary alone. The shared predicates also reached `tenancy-prior-grant-scope.ts` and
  `prove-wire-diff.ts`.
- Fix: the wordlist and its three overrides are deleted. The pre-probe wire control (`wireDeniedVisibilityPairs`) is
  the only path that refutes a lexical audience value. Without it the lexical veto decides as it did before
  TENANCY-VISIBILITY-WIRE-CONTROL.
- Pins: `tests/kernel-tenancy-visibility-wire-control.test.ts` ("FP (pmr-f2a0102aa030)"): draft / review / pending /
  unpublished anchors with no pre-probe wire control, or with only one of the two controls, reject
  `victim_anchor_public_or_shared`.
