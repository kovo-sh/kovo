# BH55 bug hunt: XFF, signed-URL traversal and compute-expr bind their controls (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/kernel/oracles/xff-ratelimit-bypass.ts` (`evaluateXffRateLimitBypass`),
  `src/server/kernel/support/signed-url-traversal.ts` (`scanKeyTraversalEscapes`) and
  `src/server/kernel/oracles/compute-expr.ts` (`evaluateComputeExprOracle`, both modes). This is a confirmation-kernel
  change, so the R3-05 review lane applies.
- Framing: defensive verification-kernel QA. Bug-hunt ddae33d51 class flush: each oracle accepted a control on another
  request plane, object or operation than the claim.

## Audit IDs

| ID                       | Surface                                      | Defect (false positive)                                                                                                                                                                                                                                                                                                                              | Guard                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------ | -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH55-MISC-ORACLE-BINDING | `evaluateXffRateLimitBypass` target identity | The target key was `normalizeCleanPath(path, true)`, which strips the query. A limiter keyed on (client IP, query parameter) that ignores X-Forwarded-For gives the spoofed pair on `?user=b` a fresh bucket while the baseline and control on `?user=a` keep counting down. Every role matched, so the bucket switch was credited as an XFF bypass. | The target is the normalized path plus its exact wire query (fragment dropped, since it is never sent). Any query difference between roles rejects as `xff_target_mismatch`. Request-plane parity now covers the query as well as the headers and body hash.                                                                                                                 |
| BH55-MISC-ORACLE-BINDING | `scanKeyTraversalEscapes` (key_traversal)    | Every non-echoed probe signed URL was paired with every non-echoed control URL. With two sibling-prefix URLs in one bucket (`uploads/<uid>/`, `thumbs/<uid>/`) and a server that sanitizes the traversal filename, the probe's `uploads/` URL "escaped" the control's `thumbs/` prefix. The in-prefix ablation reused the same unbound control URL.  | A probe URL escapes only when it is a distinct signature that leaves EVERY same-store (host + bucket) control prefix. A signature equal to any control signature is a re-served URL. The ablation arm is bound the same way: at least one ablation URL stays inside a same-store control prefix, and no same-store ablation URL leaves every control prefix.                 |
| BH55-MISC-ORACLE-BINDING | `evaluateComputeExprOracle` control binding  | The benign control was bound to the challenges by method + path only. On a multiplexed `POST /graphql`, a note operation that echoes the literal waived the `bare_arithmetic_expression` veto for a by-design calculator operation on the same route. Stored mode compared store and eval route shapes in the same way.                              | Control, challenges, and (stored mode) every store and eval exchange must also share the decoded protocol operation. This uses the shared `protocolOperationsAgree` over `decodeProtocolRequest` plus `nextActionHeadersAgree`, the same binding BH37 uses for composite controls. A mismatch rejects as `route_mismatch`. REST-on-REST keeps the exact method + path check. |

## Pins

- Rejecting FP corpus pins. Each confirms on main and rejects after the fix:
  - `tests/parity/corpus/bh55-xff-query-bucket-target-fp.json` (modernSaas path: real broker custody -> HostFactLog ->
    terminal oracle, `xff_target_mismatch`). Clean twin: `bh55-xff-query-bucket-target-twin-tp.json`.
  - `tests/parity/corpus/bh55-signed-url-sibling-prefix-unbound-control-fp.json` (proofReceipt path). Clean twin:
    `bh55-signed-url-sibling-prefix-real-escape-twin-tp.json`.
  - `tests/parity/corpus/c13-fp-compute-query-bh55-cross-op-control.json` `c13Pins` (fp `route_mismatch` + same-op
    twin). The generic proofReceipt path also rejects it (`receipt_unbuildable`).
- Unit pins with clean twins: `tests/kern-xff-ratelimit-query-bucket-target.test.ts`,
  `tests/signed-url-key-traversal-sibling-prefix-binding.test.ts` and
  `tests/kernel-compute-expr-control-op-binding.test.ts`. The last also pins a stored-mode inert control stored through
  a different Next-Action on the same route.

## Notes

- Verdict flip: the IPv6 TP in `tests/kern-modern-saas-oracles.test.ts` mixed `?a=1` into one baseline request, which
  pinned the query drift this fix closes. That baseline now uses the same query as the other roles.
- Residual, outside the lease: `terminal-oracle-registry.ts` HostFactLog custody binds a caller-supplied XFF `path`
  against the host fact by `pathAndQuery.split('?')[0]`. A pointer-ref input could restate one query for every role
  while the host recorded different queries. The modernSaas parity path builds paths from the recorded `pathAndQuery`,
  so it is bound. Ticket a follow-up to compare the full path and query in the registry custody check.
- Residual: key_traversal still cannot bind a probe URL to its response field, because `extractSignedCloudUrls`
  (`signed-url-exchange.ts`, outside the lease) does not keep the JSON path. A probe-only extra URL under a new prefix
  that no control URL has is still compared against all same-store control prefixes.
- Residual: REST operations dispatched by a query or body discriminator (`?action=`) on one path are not split by
  `protocolOperationsAgree` (REST-on-REST agrees). The control literal sits in a request slot that legitimately
  differs from the challenge slot, so whole-plane parity cannot be required here without host-attested slot facts.
