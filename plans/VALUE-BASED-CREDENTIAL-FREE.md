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

## R3-05 review (claude-opus-5-5)

- Defect: `assessPublicness` also excluded anonymous reads re-carrying a probe-differential value. For an
  authenticated probe on a query-addressed object, the object selector (`?id=x`) differs from a denied control on
  another object (`?id=y`), so a bare anonymous read of the same object stopped proving publicness and a public
  cross-tenant read confirmed (FP).
- Fix: `assessPublicness` keeps its anonymous witnesses unchanged. `hasAnonymousSameRoutePublicAccess` computes
  differential values only for a credential-free probe. `probeDifferentialValues` treats an element key (header name,
  query key, body field) that any denied control sent as a value swap, never as differential.
- Pin: `tests/parity/corpus/r305-vbcf-query-selector-anon-public-read-fp.json`.

## R3-05 review 2 (claude-opus-5-5, coverage follow-up)

- Defect 1 (`control-legitimacy.ts`): the permit-all differential baseline held only the claim control and the strict
  denied ablations. A denied same-route sibling that sent a probe query key with another value (`view=summary` vs the
  probe's `view=full`) was ignored. A header-less anonymous `2xx` re-carrying `view=full` stopped being a permit-all
  witness, and the forged-header `auth_bypass` confirmed (FP; `main` rejects). The proof-receipt `auth_bypass` path never
  reaches the publicness stage, so nothing else vetoed it. Fix: the baseline is every denied exchange on the probe's
  method + route. Extra entries only shrink the differential set.
- Defect 2 (`publicness.ts`): `hasAnonymousSameRoutePublicAccess` computed differential values for every anonymous probe
  on any spec it serves, and any denied control on any route activated them. An anonymous `v8` mutation probe then lost
  an anonymous same-verb `2xx` witness that only re-sent its object selector (`workspaceId`). Fix: differential values
  apply only on unauth-bypass surfaces, and only with >= 1 denied control on the probe's own operation.
- `scripts/kernel-manifest.json`: net-unchanged against the merge-base. The author's three
  `oracle-invariants.ts::assessPublicness` reachability entries were removed in review 1 together with the
  `assessPublicness` call they recorded. `node scripts/gen-kernel-manifest.ts --check` passes, and no membership is dropped.
- Pins: `tests/parity/corpus/r305-vbcf-control-value-swap-headerless-public-read-fp.json`, plus three unit pins in
  `tests/value-based-credential-free-check.test.ts`. All of them fail on the review-1 head.

## Evidence-binding repair (C-BIND-2G / BH85 guard)

- Defect: the merge gate failed `tests/kernel-evidence-binding-coverage.test.ts`. Two baseline selections compared the
  raw method / route against the probe outside `bindEvidence`: `checkAnonymousAblation` (`control-legitimacy.ts`) and
  `deniedControlSteps` (`publicness.ts`).
- Fix: both baselines now anchor on >= 1 denial bound to the probe's decoded operation. The raw method / route check
  stays as a sibling `&&` conjunct. Without an anchor there are no differential values, which is the
  pre-`VALUE-BASED-CREDENTIAL-FREE` behavior. Each change only shrinks the differential set compared with review 2, so no
  new confirmation path opens.
  - `control-legitimacy.ts` calls `bindEvidence` (`operationRequirement`: method, target, transport, operation key,
    origin, opaque-op veto). The permit-all baseline is every denied exchange (claim control included), the same as the
    publicness baseline.
  - `publicness.ts` cannot import `evidence-binding.ts`: the edge adds 65 import cycles (`check-unwired` new-cycle), and
    the reverse path runs `composite-terminal.ts` before `v8-oracle-families.ts` finishes initializing (TDZ). So it
    binds through the `operation` dimension's decision delegate, `protocolOperationsAgree`, plus decoded operation-key
    and origin equality. Follow-up: move the `operation` dimension into a cycle-free leaf module so this site can call
    `bindEvidence` itself (and gain the opaque-op veto, already absent here on `main`).
- `scripts/evidence-binding-baseline.json`: the `publicness.ts::evaluateMustBeNonPublicStage` exemption was pruned. The
  function now reaches the binding layer, and the guard fails stale exemptions.
- Pins (`tests/value-based-credential-free-check.test.ts`, both fail on the review-2 head): a same-route denial on
  another origin binds no baseline, so the re-carrying anonymous witness stays public. A denial on another route that
  sent the probe value shrinks the permit-all differential, so the re-carrying sibling is still a witness.
