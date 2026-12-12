# VALUE-BASED-CREDENTIAL-FREE: one value-based credential-free rule (audit ID ledger)

- Date: 2026-12-11
- Branch: `agents/fix-value-based-credential-free-check` (kernel lane, R3-05 review pending)
- Scope: confirmation-kernel `auth_bypass` permit-all witness (`checkAnonymousAblation` in
  `src/server/proof-kernel/control-legitimacy.ts`) and the publicness anonymous witnesses (`assessPublicness`,
  `hasAnonymousSameRoutePublicAccess` in `src/server/proof-kernel/publicness.ts`).
- Framing: defensive verification-kernel QA (Cohort A autopsy kernel P1).

## Audit IDs

| ID                          | Kernel surface                                        | Defect                                                                                                                                                                                                                                                       | Fix                                                                                                                                                                                                         |
| --------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| VALUE-BASED-CREDENTIAL-FREE | `isAnonymousAblationWitness`, publicness anon witness | A credential-free sibling `2xx` that re-sent the probe's bypass value (non-standard header, query pair or body field) but dropped another probe element counted as a permit-all / public witness, so true header / query / body bypasses were rejected (FN). | `recarriesProbeDifferentialValue`: a request re-carrying any value the `2xx` probe sent and every denied control lacked is never credential-free / public. No denied control means nothing is differential. |

## Pins

- `tests/value-based-credential-free-check.test.ts` (`<5s`): header / query / body re-carry siblings confirm. Bare
  anonymous `2xx`, control-shared values, and a differential header name with another value still reject.
- `tests/parity/corpus/r305-public-bare-200-without-differential-value-fp.json`: a re-carrying sibling plus a bare
  anonymous `GET 200` with no probe-differential value still rejects as permit-all (`0` FP).
- The claim's own anonymous probe stays a public witness in `assessPublicness`. Share-capability reads on non-bypass
  specs keep their veto.
