# C-BIND-2D-ORACLES-A: auth, browser, compute, RLS, file, flow, identity and boundary oracles bind evidence (audit ID ledger)

- Date: 2026-12-11
- Scope: evidence-binding slice 2 (stream A). Seven baselined oracle evaluators move onto `bindEvidence`
  (`src/server/kernel/support/evidence-binding.ts`): `auth-state-machine.ts`, `browser-exec.ts`, `compute-expr.ts`,
  `field-scope-rls.ts`, `file-boundary.ts`, `flow-canary.ts`, `identity-binding.ts`. The BoundaryWitness E1 anon control
  (`boundary-witness.ts`) binds the same way. The primitive gains one additive dimension, `origin`. The seven entries
  leave `scripts/evidence-binding-baseline.json`; the new reject codes are registered in the reject lattice; the
  kernel manifest is regenerated. Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. A control, denied witness or bracketing replay must be bound to the claim
  it supports. An unobserved fact is missing evidence (lattice F), never a refutation; a decoded contradiction maps to
  the refuted code, both through `evidenceBindingRejectSuffix` (`0` FP on clean twins).

## Audit IDs

| ID                                 | Surface                                            | Defect (false positive)                                                                                                                                                                                                                                                                    | Guard                                                                                                                                                                                                                                                                           |
| ---------------------------------- | -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-2D-ORACLES-A                | `evidence-binding.ts` `origin` dimension           | Citations with no decodable request (browser navigations, host-projected flow facts) had no shared binding: each oracle compared origins locally or not at all.                                                                                                                            | Additive `{ dimension: 'origin' }` requirement over `normalizeHttpOrigin`: unparseable = `unobserved_fact`, decoded mismatch = `origin_mismatch` (contradiction); `tests/evidence-binding-matrix.test.ts` origin case.                                                          |
| C-BIND-2D-FLOW-CANARY-ORIGIN       | `flow-canary.ts` `evaluateFlowCanary`              | `FlowCanaryFact` had no origin and `requestTarget` is `METHOD path`. An anonymous 401 replay of the probe path on another origin (a gateway that gates every `/api` route) satisfied the only publicness veto, so a note public on the API origin confirmed as `cross_tenant_data_access`. | Required `FlowCanaryFact.origin` (filled by the adjudicator `toFlowFact` and the KIS projection); anon control bound to the probe origin -> `anon_origin_unbound` / `anon_origin_unobserved`; pin `flow-canary-fp-anon-control-other-origin` (twin `flow-canary-tp-rest-json`). |
| C-BIND-2D-BOUNDARY-WITNESS-ORIGIN  | `boundary-witness.ts` `sameObjectAnonControl` (E1) | The E1 anon control matched only by `sameConcreteTarget`; `operationKey` excludes the origin, so an anon 401 on another origin certified a cross-tenant read of a route public on the probe's origin.                                                                                      | Anon control must also bind the probe's decoded operation (`operationRequirement`, origin included) -> `missing_same_object_anon_control`; corpus `c10-fp-tenancy-anon-control-cross-origin-read` (clean twin: same origin confirms).                                           |
| C-BIND-2D-FIELD-SCOPE-MASK-BINDING | `field-scope-rls.ts` witness bracketing            | Bracketing masks were selected by `sameConcreteTarget` + a local `sameSession`; neither compares origin, so masked replays on another origin bracketed the bypass.                                                                                                                         | `bindEvidence([operation(priv, mask), principal(low, mask)])` replaces `sameSession` -> `witness_session_unbound`; unit pin in `tests/kernel-k2a-field-scope-rls.test.ts` (confirms on base, rejects after).                                                                    |
| C-BIND-2D-FILE-BOUNDARY-WRITE-OP   | `file-boundary.ts` write / archive-slip arms       | Control and variant were bound by origin + method + pathname only, so a control on another decoded operation of a multiplexed route (JSON-RPC method) stood in for the variant's operation.                                                                                                | `operationRequirement(control, variant)` -> `control_operation_unbound` / `_unobserved`; unit pin in `tests/kernel-file-boundary.test.ts` (confirms on base). Read mode keeps its sentinel-only route contract (residual).                                                      |
| C-BIND-2D-COMPUTE-EXPR-OP          | `compute-expr.ts` same-exchange + stored modes     | The BH55 local `sameOperation` (`protocolOperationsAgree`) was a per-site dual path that ignored origin in same-exchange mode and bound two equal codec sentinel opIds.                                                                                                                    | `bindEvidence` operation requirement per exchange vs its control (Next-Action header parity stays local: the recorded request carries no transcript entry) -> `control_operation_unbound` / `_unobserved`; BH55 pin now names `control_operation_unbound`.                      |
| C-BIND-2D-AUTH-SM-OP               | `auth-state-machine.ts` N vs T, R vs B             | Control and readback were bound by origin + method + concrete path; the decoded operation on a multiplexed route was not part of the binding.                                                                                                                                              | `operationRequirement(t, n)` / `(b, r)` after the concrete-path checks -> `auth_state_machine_{control,readback}_operation_{unbound,unobserved}`; unit pin + same-operation twin.                                                                                               |
| C-BIND-2D-IDENTITY-BINDING-CONTROL | `identity-binding.ts` pre-binding control          | The control `shape` compared origin locally.                                                                                                                                                                                                                                               | Origin leaves `shape`; the control must bind R's decoded operation (`operationRequirement`) -> `pre_binding_control_missing`; unit pin `FP(g10)`.                                                                                                                               |
| C-BIND-2D-BROWSER-TWIN-ORIGIN      | `browser-exec.ts` clean twin                       | The clean-twin origin was a local comparison folded into `xss_clean_twin_not_same_page`.                                                                                                                                                                                                   | `origin` requirement (target vs twin) -> `xss_clean_twin_origin_unbound` / `_unobserved`; unit pin in `tests/kernel-c13-oob-browser.test.ts`.                                                                                                                                   |

## Notes

- No BH37–BH56 ledger names any of these files. The only per-site binding they carried that this stream folds is
  BH55's `sameOperation` in `compute-expr.ts`.
- Kept local on purpose, because each is stricter than or different from the primitive's dimensions:
  - Concrete-path / exact-shape equality (`sameConcreteTarget`, `sameOp`, `sameShape`, `routeKey`): `operationKey` is
    template-level.
  - `requestSig` request-plane parity in auth-state-machine: its volatile-header set differs from `nonCredHeadersMatch`.
  - `credKey` principal parity in auth-state-machine: the principal dimension fails anonymous pairs closed, and the
    custody code is integrity-class.
  - Negated "must differ" operation checks (field-scope-rls witness vs priv): `!bound` would read an opaque decode as
    "different", which fails open.
  - Veto sweeps (auth-state-machine consent sweep, identity-binding anon veto): a stricter match there fires the veto
    less often, which fails open.
- Wiring outside the kernel: a required `origin` on `FlowCanaryFact` needs its two producers to fill it.
  - `verify/adjudicator/v11-claim-adjudicator.ts` `toFlowFact`: one field.
  - `verify/replay/kernel-input-snapshot.ts` `flowFactsOf` / `hydrateFlowCanaryInput`: the KIS projection now carries
    the real origin instead of `''`.
- `c2-p2` purity pin: flow-canary now imports `evidence-binding.ts`. The oracle itself still parses no body and
  imports no codec or fact-graph module.
- Residuals (follow-up):
  - file-boundary read mode has no route binding. A traversal in a path segment changes the template, so the
    operation dimension would drop real reads; the 256-bit sentinel remains the guard.
  - browser-exec stored-twin persona parity stays local; navigations carry no `FactExchange`.
  - compute-expr same-exchange exchanges with no recorded origin bind as `''` on both sides, the same behaviour as
    before.
