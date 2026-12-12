# BH84 bug hunt: third-party role-mint pass binds the delta to the written field (audit ID ledger)

- Date: 2026-12-11
- Scope: the role-mint third-party exemption `isThirdPartyMutation` in `src/server/composite-terminal.ts`
  (confirmation-kernel file, R3-05 lane).
- Framing: defensive verification-kernel QA. An independent observer's before/after reads must show the mutation's
  written field change to its requested value, with no other write between the reads, before an unverified role
  mutation counts as terminal (`0` FP on clean twins).

## Audit IDs

| ID                                | Surface                                                              | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                 | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| --------------------------------- | -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH84-THIRD-PARTY-ROLE-FIELD-DELTA | `isThirdPartyMutation` -> `evaluateRoleMutationProtectedEffectGuard` | The exemption needed only `bl < t < rb` plus any non-volatile fingerprint delta between the observer's reads (`hasStateDelta`). It never checked that the delta was on the field `t` wrote or equal to its requested value, and never looked for other writes between `bl` and `rb`. A no-op role PATCH (200) plus the target user's own bio write in the window confirmed a role mint although the role never changed. | `t` must be 2xx and its own echo must not contradict a requested value. Its decoded request body members (scalar only; none, a non-scalar member, or any query or past-ceiling argument fails closed) are the written fields. The observer reads must be body-less reads of the bare record (no sub-resource), paired by their exact view (origin, method, raw path with case and `;` parameters kept, every query and request-header value including credentials in wire order per name, except cache-buster query keys (volatile state keys that the non-auth query also drops) and volatile transport headers). The observer's `rb` must show every written field at its requested value and `bl` must show every one of them with another value (case/space-insensitive) (`hasWrittenFieldDelta`). Any exchange other than `t` in, or unordered against, the `bl..rb` window vetoes the pass (`hasInterveningExchange`), except a cited (or `t`'s actor's) bare denial (denied/not-found status, trivial body, response text naming neither the record nor a written value) and observer re-reads of the record consistent with `t` causing the change (before `t`: still the old values; after `t`: already the requested ones). Before `bl`, any write (it may be queued and land late, in any value form) or a read whose request (args, body or an exact path token) carries a written value vetoes too. A write that starts before `rb`'s host-recorded end counts as in the window. BH74's volatile query pairing (`?ts=1` / `?ts=2`) and `hasStateDelta` stay. Pins: corpus `bh84-role-mint-third-party-off-field-intervening-write-fp` and `bh84-role-mint-third-party-off-field-delta-fp` confirm on main and reject after the fix (`terminal_impact/terminal_impact_unproven`). The clean twin `bh84-role-mint-third-party-written-field-tp` still confirms. Unit pins are in `tests/role-mint-third-party-field-delta-binding.test.ts`. |

## Notes

- The shared `bindEvidence` `delta` dimension (`isReadbackBoundToTarget` + `hasBracketingBaselineDelta`) and
  `isBoundReadbackDelta` pair baselines by the full query (`canonicalReadbackRouteKey`). Routing this pass through them
  would drop BH74's volatile-query pairing (`?ts=1` / `?ts=2`), so the field binding is local to the exemption and the
  record binding stays `observedReadKey`.
- Fail-closed recall cost: a GraphQL/RPC role write whose arguments are variables (not record field names), or a
  nested request body, no longer takes the third-party pass. Those still confirm through the protected-effect exercise.
- The BH74 unit clean twin's terminal step now records its request body (`{ role: 'admin' }`); without one there is
  no written field to bind.
- R3-05 review (round 1) found two bypasses of the first cut: a co-written field (`{ role, bio }` with the role already
  held) carried the delta through `some`, and a side-effecting GET by another actor was skipped as a read. A query-carried
  role and a body member past the REST codec's slot ceiling also fell out of the bound fields. Fixes: every written field
  must change, query/truncated arguments fail closed, and the window veto keys on "not an observer re-read" rather than
  "not a read". Cited same-actor hops that name the record also veto. Pins: corpus
  `bh84-review-role-mint-third-party-role-noop-cowritten-field-fp` and `bh84-review-role-mint-third-party-side-effect-get-fp`
  (both confirm on the first cut), plus four `BH84 review` unit pins.
- Known limitation: without a field-name wordlist (banned), a body writing only a profile field to a role-shaped path is
  still treated as the role write; binding to the claimed field needs a schema or receipt change.
- R3-05 review (round 2) found two bypasses of the round-1 cut: an observer re-read between `bl` and `t` already showing
  the requested role was exempt (a volatile query key kept it out of the zero-delta veto), and the cited same-actor hop
  exemption matched only path segments (an alias-addressed approval hop slipped through). Fixes: observer re-reads are
  exempt only when consistent with `t` causing the change, the cited-hop exemption is gone, denied writes are exempt only
  with a trivial body, observer reads must be the bare record (no sub-resource, no wrapper unwrap), and `t` must be 2xx.
  Pins: corpus `bh84-review2-role-mint-third-party-pre-probe-observer-reread-fp` and
  `bh84-review2-role-mint-third-party-alias-addressed-same-actor-hop-fp` (both confirm on the round-1 cut), plus the
  `BH84 review2` unit pins and a post-probe re-read clean twin.
- R3-05 review (round 3) found three bypasses of the round-2 cut: an observer read carrying a request body or a
  method-override header (a read method that writes), an auth-shaped query key (`token`, `code`) dropped from the pairing
  key so a magic-link read paired with a plain read, and a 403 whose `error`-keyed body echoed the landed record. Fixes:
  observer reads must be body-less and the pairing key binds query and request-header names; denials are exempt only
  when cited or by `t`'s actor and their response text names neither the record nor a written value. Pins: corpus
  `bh84-review3-role-mint-third-party-method-override-observer-read-fp`,
  `bh84-review3-role-mint-third-party-dropped-token-query-observer-read-fp` and
  `bh84-review3-role-mint-third-party-error-shaped-denied-write-fp` (all confirm on the round-2 cut), plus the
  `BH84 review3` unit pins.
- Residual status trust: a cited bare denial (for example the pre-escalation control of another persona) is treated as
  having no effect, as denied controls are throughout the kernel; a write-then-check server answering a bare 403 is
  outside this pass's model.
- R3-05 review (round 4) found three long-standing view-pairing holes the earlier cuts left open: a tenant-selecting
  header, cookie or auth-shaped query VALUE differing between the observer reads, matrix (`;`) parameters dropped by
  canonical segments, and case-variant record ids pairing (canonical segments lowercase). Fix: observer reads pair on
  their exact view (see the guard above). Recall cost: an observer whose session credential rotates between the two
  reads no longer takes the third-party pass. Pins: corpus `bh84-review4-role-mint-third-party-header-selected-observer-view-fp`,
  `bh84-review4-role-mint-third-party-matrix-param-observer-view-fp` and
  `bh84-review4-role-mint-third-party-case-variant-record-baseline-fp` (all confirm on the round-3 cut), the `BH84
  review4` unit pins and a volatile query/header clean twin.
- R3-05 review (round 5) found two view-key holes in the round-4 cut: `isVolatileStateKey` alone also blanked
  view-selecting query keys (`version`, `rev`, `sid`, `*_at`), and sorting `[key, value]` pairs collapsed the order of a
  repeated key (first-value servers read another view). Fixes: only cache-buster keys (volatile state keys that
  `canonicalNonAuthQuery` also drops: `ts`, `nonce`, `timestamp`, `exp`, `expires`) may differ, and pairs sort stably by
  name only. Pins: corpus `bh84-review5-role-mint-third-party-volatile-query-revision-view-fp` and
  `bh84-review5-role-mint-third-party-duplicate-query-key-order-view-fp` (both confirm on the round-4 cut) and the
  `BH84 review5` unit pin. Residual (non-blocking): `user-agent` is a shared volatile transport header, so a
  user-agent-selected view still pairs.
- R3-05 review (round 6) found that a write accepted before `bl` (a 202 queued job, another path carrying the value, or
  a replica-lagged baseline) could land inside the window and own the delta, since the window started at `bl`. Fix:
  before `bl`, any non-exempt exchange that is a job/handle stub write or whose request carries a written value vetoes.
  Hardening: `t`'s echo must not contradict the requested value, and the baseline difference is case/space-insensitive.
  Pins: corpus `bh84-review6-role-mint-third-party-pending-async-prebaseline-write-fp` (confirms on the round-5 cut) and
  the `BH84 review6` unit pins.
- R3-05 review (round 7) found that the round-6 pre-baseline check (job-stub shape or literal written value) missed a
  `202` with an empty body carrying an encoded value (`role_id: 3`). Fix: before `bl`, any non-read exchange other than
  `t` (except an exempt bare denial) vetoes, whatever its value form or reply. Recall cost: a chain with a setup write
  before the observer's baseline read no longer takes the third-party pass (the protected-effect exercise still can).
  Residual: a read method whose side effect is queued before `bl` and carries no written value. Pins: corpus
  `bh84-review7-role-mint-third-party-queued-empty-accept-prebaseline-write-fp` (confirms on the round-6 cut) and the
  `BH84 review7` unit pin.
- R3-05 review (round 8) found a pre-baseline read carrying the written value as a path token (not a decoded arg) and a
  write starting while `rb` was still in flight (ordered after `rb` by seq/start only). Fixes: value carriage also
  matches exact decoded path tokens, and a later-ordered write is outside the window only when it starts at or after
  `rb`'s recorded end (`endedAt`, else `startedAt + durationMs`). Pins: corpus
  `bh84-review8-role-mint-third-party-path-carried-value-prebaseline-read-fp` (confirms on the round-7 cut) and the
  `BH84 review8` unit pins (the in-flight overlap is unit-only: the parity corpus format carries no step intervals).
- R3-05 review (round 9) found that only pre-baseline reads were checked for carrying a written value: `bl`, `rb` and
  exempt observer re-reads (e.g. `?role=admin` on the observer's own GET, a read that writes) were not, and header
  values were never scanned. Fix: every observer re-read (`bl` and `rb` included) must carry no written value, and value
  carriage also matches exact tokens of request-header values (credentials included; an opaque token that merely
  contains a role word is not a token match). Pins: corpus
  `bh84-review9-role-mint-third-party-value-carrying-observer-read-fp` (confirms on the round-8 cut), the `BH84 review9`
  unit pins, and an opaque-credential clean twin.
- R3-05 review (round 10, independent `claude-opus-5-5` session): APPROVE. No realistic bypass remains outside the accepted
  residuals; the clean twins `bh84-role-mint-third-party-written-field-tp`, `bh74-role-mint-third-party-volatile-query-tp`
  and `bfla-vertical-tp` still confirm. Bypass-variant pin: `bh84-review10-role-mint-third-party-pending-grant-subresource-view-fp`
  (a pending grant read through a sub-resource; confirms on main and on the first cut, rejected now).
- R3-05 review (round 11, independent `claude-opus-5-5` session): APPROVE. The diff only narrows the pass (the new
  `observedReadKey` is strictly finer than main's `epKeyOf` key). Bypass-variant pin:
  `bh84-review11-role-mint-third-party-case-only-baseline-delta-fp` (the observer baseline differs from the requested
  role only by case; confirms on main, rejected now).
- Every `bh84-*-fp` corpus pin confirms on main and rejects after the fix, except
  `bh84-review5-role-mint-third-party-volatile-query-revision-view-fp`: main's pairing key kept the `version` value, so
  it guards against a regression introduced by an intermediate cut (round 4) and rejects on both.
- Accepted residuals: a cited bare denial is trusted to have had no effect (kernel-wide status trust); written fields are
  not checked to be role-named (R2 bans name wordlists); shared volatile transport headers (e.g. `user-agent`) may differ
  between paired reads; persona distinctness is trusted kernel-wide; value carriage on reads is literal (an encoded or
  derived value form on a read is not matched; writes before `bl` veto in any form); causes outside the host transcript
  (cron, a stale cached baseline) are not observable.
