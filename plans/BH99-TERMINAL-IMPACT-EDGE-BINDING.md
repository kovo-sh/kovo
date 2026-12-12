# BH99 bug hunt: composite terminal impact gate counts only binding edges (audit ID ledger)

- Date: 2026-12-11
- Scope: `verifyTerminalImpactGate` and `verifyValueBinding` in `src/server/composite-receipt.ts` (confirmation
  kernel, R3-05 lane). The
  `hasVerifiedTermValueBinding` flag it passes to `evaluateOwnScopeTerminalGuard` (`v8-oracle-families.ts`, unchanged).
- Framing: defensive verification-kernel QA. A terminal flip may only rest on an edge that actually binds an upstream
  value or capability into the terminal (`0` FP on clean twins).

## Audit IDs

| ID                                | Surface                                                                    | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| --------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH99-TERMINAL-IMPACT-EDGE-BINDING | `verifyTerminalImpactGate` -> `evaluateOwnScopeTerminalGuard` `hasValBind` | `hasVerifiedTermValueBinding` counted any verified `value_binding` into the terminal hop, including digest edges `verifyValueBinding` marked `bindingMode: 'decorative'` (value echoed back, never host-injected). Its siblings (`hasTermEdge`, `hasExpEdge`, `hasVerifiedTermStateTransition`) already dropped those via `isPrecondEdge`. With a same-credential 403 control, `flip = isDenied(cSt) && hasValBind` became true and an own-collection GET or plain own-org POST terminal skipped `OWN_COLLECTION_GET_ERR` / `OWN_COLLECTION_POST_ERR` and confirmed (`broken_access_control`, `bfla`, `business_logic`). | One shared predicate `liveTE` (not a precondition/decorative edge, into the terminal hop, verified) now backs `hasTermEdge`, `hasExpEdge` and `hasVerifiedTermValueBinding`, so every terminal-edge consumer applies the same binding filter (one path, no per-flag drift). `composite-receipt.ts` shrinks (byte- and line-negative). Pins: `tests/parity/corpus/bh99-decorative-value-binding-own-collection-{get,post}-fp.json` confirm on main and reject after the fix; `tests/composite-decorative-value-binding-own-scope-guard.test.ts` pins all three classes plus the host-injected (causal) clean twin, which still confirms. |

## R3-05 review (claude-opus-5-5, independent fresh session)

- Bypass found and closed: `verifyValueBinding` drew candidate targets from every exchange of the target hop,
  controls included. An edge could name (or, with no `targetExchangeId`, fall on) a denied same-credential control
  that carried the value only in a header, while a second denied control without the value satisfied `liveDigest`'s
  refused-minus-value witness. The edge verified as non-decorative and flipped the own-scope guard although the
  terminal never carried the value. Guard: a `value_binding` target is never a control arm (filtered at the shared
  primitive, so every edge consumer inherits it). Pin:
  `tests/parity/corpus/bh99-r305-control-only-value-binding-own-collection-get-fp.json` (confirms on main, rejects at
  `edge_binding`). No corpus TP or composite test changes verdict.
- Round 2 (independent fresh session): the control-arm filter still let a setup or cleanup arm exchange in the
  terminal hop be the target. A denied cleanup-arm exchange carrying the value only in a header, plus a denied control
  without it, verified as a live edge and the own-collection GET confirmed. Guard: `verifyValueBinding` keeps only
  execution arms (`isExecArm(r, isTermTo) && !isCtrlArm(r)`, probe-only on the terminal hop), the same convention
  `verifyAsyncPivotBinding` already applies. Pin:
  `tests/parity/corpus/bh99-r305-cleanup-arm-value-binding-own-collection-get-fp.json` (confirms on main, rejects at
  `edge_binding`). A setup-only terminal hop (H-11 unit case) now rejects at `edge_binding` instead of
  `terminal_impact`; no corpus TP changes verdict.

## Notes

- Bug-hunt fingerprint: `src/server/composite-receipt.ts:verifyTerminalImpactGate:decorative-edge-as-binding`.

- The parity fixture builder cannot attach `injectedRequestDigests`, so the causal clean twin lives in the unit test.
- `hasTermCrypto` is unchanged: `derived_crypto_binding` edges carry no `bindingMode`.
- Open residual (not fixed here): `liveDigest`'s refused-minus-value witness does not check the terminal's own
  same-credential control. If that control is the identical request (value included) and is also denied, an extra
  denied control without the value still makes the edge live. Requiring the denied terminal control to lack the value
  would reject the legitimate host-injected twin, so this needs a separate design (follow-up ticket).
