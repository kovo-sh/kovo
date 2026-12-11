# BH57 bug hunt: CSRF readbacks bound as one request, readback echo is not persistence (audit ID ledger)

- Date: 2026-12-11
- Scope: the `csrf_bypass` confirmation-kernel verdict (`kernel/oracles/protocol-state.ts` `evaluateCsrfBypass`) and
  two new shared primitives in its existing sibling support module (`kernel/oracles/protocol-state-helpers.ts`
  `sameRequest`, `requestCarries`). The step-up leaf/raw-body primitive `carries` moves into the same sibling
  unchanged, so `protocol-state.ts` does not grow. This is a kernel behavioral change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. The after-readback must observe the canary as victim state. A readback
  that sends the canary itself proves nothing about the cross-origin write (`0` FP on clean twins).

## Audit IDs

| ID                                  | Surface                                                      | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ----------------------------------- | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH57-CSRF-READBACK-QUERY-REFLECTION | `evaluateCsrfBypass` readback custody (`sameTarget`, canary) | `sameTarget` (via `targetOf` -> `normalizePath`) drops the query, so a plain GET before-readback and an after-readback GET carrying the canary in its own query passed `readback_mismatch`. Only the controls' `requestJson` was canary-checked. On an endpoint that echoes query values as whole JSON leaves, the after-readback body held the canary and differed from the before body, so a token-less cross-origin 2xx write that persisted nothing confirmed `csrf_bypass`. | Both readbacks must now be one request sent twice: `sameRequest` binds the raw `pathAndQuery`, the body text (a string `requestJson` verbatim, because `canonicalJson` collapses non-container strings to one marker) and the canonical request headers, else `readback_mismatch`. Any echo of the request is then identical in both readbacks, so a deterministic reflection surfaces as `canary_preexisting`, whatever encoding the server decodes. `requestCarries(ex, v)` adds a veto for readbacks that store their own input: `v` in the body text or parsed canonical JSON, the raw or percent/`+`-decoded target, or a request header (case-insensitive; malformed escapes fail closed; it reuses `carriedOutsideBody`). Either readback carrying the canary rejects with `state_not_persisted`, and the control canary check (`control_carries_canary`) uses the same primitive. No new reject codes. Pins: `tests/csrf-bypass-readback-query-reflection.test.ts` (rejecting cases confirm on main and reject after the fix; clean twins confirm on both). Corpus `c13-fp-protocol-r305-bh57-csrf-readback-query-reflection` and reviewer case `c13-fp-protocol-r305-bh57-review-csrf-readback-string-body-echo` `c13Pins`: 8 FP pins confirm on main and reject after the fix; plain-GET, same-query and identical-header clean twins still confirm. |

## Independent review (R3-05)

- A fresh `claude-opus-5-5` session reviewed the first revision, which bound only `pathAndQuery` and scanned the
  canonical body. It found a residual: a readback with a top-level JSON string body (the host `tryParseJson` keeps
  `"..."` bodies as strings) was invisible to `canonicalJson`. Transformed carriers in the body or headers
  (percent-encoded leaf, upper-cased header, percent-encoded cookie value) also still confirmed. The reviewer
  proposed binding the readbacks as identical requests rather than chasing decoders. The final revision does that
  (`sameRequest`), and its bypass pins live in `c13-fp-protocol-r305-bh57-review-csrf-readback-string-body-echo`.
- A second fresh `claude-opus-5-5` review of the final revision found no new accept path (every edit only adds a
  reject). It pinned the widened `control_carries_canary` carrier (a raw or percent-encoded query value or a request
  header, with a lagged control write) and readbacks that differ only in a request header in
  `c13-fp-protocol-r305-bh57-review2-csrf-control-query-header-carrier`.

## Notes

- The canary has a host-minted entropy floor (`MIN_CANARY_CHARS`), so the substring scan in `requestCarries` cannot
  match by accident on clean readbacks.
- `sameRequest` is exact. Readbacks that differ only in query-key order, or that carry per-request header nonces, now
  reject (fail closed). The prove adapter records only script-supplied resolved headers (`requestHeaders`), and a
  readback replays one read request, so live clean twins keep confirming.
- Accepted true-positive loss: a search-by-canary readback pair (both readbacks `GET ?q=<canary>`) now rejects. A
  readback that persists its own input (for example a "last query" feature) would otherwise look like the probe's
  write.
- Residual (out of scope): a GET readback that stores a transformed copy of its own input (for example one that
  percent-decodes a body leaf before saving it) and returns it only on the next read is still not vetoed. Closing
  this needs host-attested write facts for readbacks.
- Residual (out of scope): the step-up `sends(after)` veto still matches only `encodeURIComponent(v)` in the raw
  target, so alternate percent-encodings or header carriers are not vetoed there. It cannot simply reuse
  `requestCarries`: step-up values can be short, and the same `sends` also feeds the identity-rebind positive, where a
  substring/header match would loosen the confirm path. Ticket a follow-up with a statePath-bound carrier check.
