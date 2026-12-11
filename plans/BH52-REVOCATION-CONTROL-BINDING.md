# BH52 bug hunt: revocation and stale-privilege witnesses bound to the operation (audit ID ledger)

- Date: 2026-12-11
- Scope: the `temporal_revocation` oracle (`kernel/oracles/temporal-revocation.ts` `revocationEffectWitnessed`) and
  the stale-privilege terminal guard (`kernel/support/stale-privilege-guard.ts` `allDeniedFor`, Rule A `sameOp`, and
  the Rule C `splitOp` stale-generation split).
- Framing: defensive verification-kernel QA. A denial or effect witness proves something about the claim only when it
  is bound to the claim's operation and its place in host order (`0` FP on clean twins).

## Audit IDs

| ID                              | Surface                                                        | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH52-REVOCATION-CONTROL-BINDING | `revocationEffectWitnessed` (temporal revocation)              | The revocation EFFECT (same binding 2xx on another surface before the event, 401 after it) only required `before.seq < rev.seq < after.seq`. It never required the 401 to precede the post-revoke replay. An unrelated 2xx POST labelled `logout`, a replay that still read private data (nothing was revoked), and a later real logout (never passed to the oracle) whose 401 was cited as `effect.after` confirmed `same_surface_reuse`.                                                                                                                                                                         | The effect witness now also requires `effect.after.seq < replay.seq`: the 401 must sit between the labelled revocation and the replay, so it can only be the effect of that event. Pins: `tests/kernel-temporal-revocation-effect-ordering.test.ts` and corpus `c23-fp-revocation-effect-after-replay` (logout / token_revoke / password_reset variants reject with `revocation_effect_unwitnessed`; the clean twin, whose 401 precedes the replay, still confirms). Each FP pin confirms on main.                                                                                                                          |
| BH52-REVOCATION-CONTROL-BINDING | `allDeniedFor` / Rule A `sameOp` / `splitOp` (stale privilege) | Operation identity was `method + path` only. On a shared GraphQL / JSON-RPC / tRPC path every operation shares both. The terminal control that the elevation proof itself requires (the base session refused on `POST /graphql` for the export operation) matched the self-mint (`POST /graphql` `createApiKey`), so `nonSelfOwnedElevation` was vacuously true and a by-design self-minted key confirmed `stale_privilege_use` elevation. On REST the paths differ and the guard already rejected. Rule A's terminal-control filter and the Rule C stale-generation split had the same route-family-only binding. | One local primitive `sameOperation` (method, path, and the shared `protocolOperationsAgree` over `decodeEntryRequest`, the BH37 decoded opId binding plus the Next-Action header check) now backs all three call sites; the method+path dual path is deleted. Pins: corpus `bh52-spu-graphql-self-minted-key-other-op-control-fp` (confirms on main, rejects `terminal_impact/terminal_impact_unproven`) and the clean twin `bh52-spu-graphql-mint-op-denied-elevation-tp` (the base session refused on the mint operation itself still makes the key a non-self-owned elevation, and the chain confirms before and after). |

## Notes

- Rule A narrowing: `sameOp` now drops pre-chain controls on another operation of a shared path. Those controls
  were never controls of the terminal operation. A clean off-operation 403 no longer satisfies the "some clean
  denial" check, and a defective off-operation control no longer vetoes. The terminal control the composite gate
  selected is still always included (it is bound with `protocolOperationsAgree` upstream).
- The corpus TP/FP pins above run through `verifyCompositeReceipt` (stale privilege) and the c23 universal impact
  seam (temporal revocation), so no adapter-boundary unit pin is needed.

## R3-05 independent review (claude-opus-5-5, fresh session)

- No new accept path: `sameOperation` is the old method+path match plus `protocolOperationsAgree`, so each call site
  only tightens. REST/REST pairs are unchanged apart from the existing Next-Action header check. Mixed transports
  never agree.
- Reviewer bypass pins (both confirm on main, both reject after this fix):
  `r305-bh52-spu-graphql-operation-name-selected-control-fp` (one multi-operation document, where `operationName`
  selects the refused operation) and `r305-bh52-spu-jsonrpc-mint-path-other-method-denial-fp` (a JSON-RPC method on
  the mint path). JSON-RPC clean twin: `bh52-spu-jsonrpc-mint-repeat-new-envelope-id-tp` (the same call with a new
  envelope id still confirms).
- Request-level parity was tried and withdrawn. Requiring the refused control to repeat the mint request exactly
  (BH39 query / header / body parity) lost the TP `spu-stale-invite-elevated-admin-read-tp`, whose refused control
  legitimately redeems a different (revoked) invite on the same operation. A denial of the mint binds at operation
  granularity, not request granularity.

## R3-05 review round 2 (claude-opus-5-5, fresh session): APPROVE

- A differential run of all composite corpus files on main and this branch shows only the intended FP flips. No TP
  is lost.
- Reviewer bypass pin `r305-bh52-review2-spu-graphql-synthetic-control-other-op-clean-denial-fp` covers Rule A
  `sameOp`. The only control on the terminal GraphQL operation used a synthetic credential, and the only clean
  denial was another operation on the same path. Under method + path alone, that off-operation denial lifted the
  `control_credential_mutated` veto. The case confirms on main and rejects after the fix. Clean twin:
  `bh52-spu-graphql-same-op-clean-denial-tp` (the session is refused on the terminal operation itself) confirms on both.
- The reviewer accepted both residuals below as follow-up tickets; the opaque-opId one has priority.

## R3-05 review round 3 (claude-opus-5-5, fresh session): APPROVE

- Both kernel edits only add conjuncts: `e.after.seq < replay.seq` in `revocationEffectWitnessed`, and
  `protocolOperationsAgree` in `sameOperation`. Every accept site (`allDeniedFor` inside `nonSelfOwnedElevation`,
  and `splitOp` inside `secReplaysRevoked`) only tightens.
- Rule A narrowing lifts a veto only when no denied control of the terminal operation remains (no terminal control,
  no primary denial). Rule C then cannot accept (both proofs need a denied control in that set), so only the
  foreign-data early return is reachable. That matches the existing REST behaviour for off-path controls.
- Reviewer bypass pin `r305-bh52-review3-spu-server-action-mint-path-other-action-denial-fp` covers the Next-Action leg
  of `sameOperation`. The refused control is another server action on the mint's `POST` path, with an identical body.
  The case confirms with the pre-fix guard and rejects after the fix. Clean twin:
  `bh52-review3-spu-server-action-mint-action-denied-elevation-tp` (the session is refused on the mint's own action) confirms.

## Residuals (out of lease; follow-up streams)

- **Opaque operation keys agree (shared primitive).** Every GraphQL document past the decoder bound decodes to the same
  opaque `gql:truncated` opId, as do invalid/unknown persisted hashes, so `protocolOperationsAgree` reports two
  different such documents as one operation. This affects every caller (`composite-receipt.ts`,
  `composite-terminal.ts`, `victim-setup-idor.ts`, and this guard), not only BH52. The fix belongs in
  `protocolOperationsAgree` (`kernel/invariants/victim-setup-idor.ts`) or as an exported opaque marker from
  `protocol/codecs/graphql.ts`. Both files are outside this lease. A kernel-side sentinel string table here would be a
  second source of truth.
- **Argument-selected actions.** A REST `?action=` query value, a REST body action field, or a generic JSON-RPC
  `call` whose params name the target function all share one operation key. Telling an action selector apart from an
  object id (the invite-code TP above) needs host-attested dispatch facts, not a field-name wordlist (seam rule R2).
  This is the same residual BH36 recorded for header-dispatched operations.
