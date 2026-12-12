# BH100 bug hunt: XFF rate-limit bypass needs reset evidence to rule out a window rollover (audit ID ledger)

- Date: 2026-12-11
- Scope: the `xff_ratelimit_bypass` confirmation-kernel oracle (`src/server/kernel/oracles/xff-ratelimit-bypass.ts`
  `evaluateXffRateLimitBypass`) and its new reject code in `src/server/verify/leads/reject-lattice.ts`. This is a
  behavioral kernel diff, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. Missing evidence must be a missing-evidence reject, never a pass
  (`0` FP on clean twins).

## Audit IDs

| ID                                  | Surface                                              | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ----------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH100-XFF-RATELIMIT-ABSENT-EVIDENCE | `evaluateXffRateLimitBypass` step 5 (rollover guard) | The only natural-window-rollover guard (`ratelimit_window_rolled_over`) ran only when the baseline carried a reset, structured `reset=` or 429 `Retry-After` value. With none (`earliestMs === null`) it was skipped. A fixed-window limiter keyed on the socket IP (it ignores X-Forwarded-For) that sends only limit/remaining headers and drains its bucket in the baseline (1, 0, 0 with 429) yields, after the shared window rolls over, a spoofed arm at 1, follow-up at 0 and a 429 control at 0. That passes the fresh-bucket check, the spoof step and the `matchesStepOrDepleted` 429 branch, so it confirmed. | Absent reset evidence now rejects with `xff_missing_reset_evidence` (missing evidence `valid_ratelimit_reset_header`), classified `flash_suppliable` in the reject lattice: the host re-probes, it is never a lead and never a refutation. The rollover guard now always runs. Pins: `tests/kern-xff-ratelimit-depleted-window-rollover.test.ts` (the no-reset depleted trace confirms on main and rejects after the fix; the same trace with far-future reset and Retry-After evidence still confirms) and parity corpus `bh100-xff-depleted-window-rollover-no-reset-fp` (FP, confirms on main) with clean twin `bh100-xff-depleted-window-rollover-twin-tp` (legacy headers plus reset, still confirms through the real broker). |

## R3-05 review

- Independent fresh-session review (`claude-opus-5-5`) found a variant of the same failure class: `earliestBaselineExpiryMs`
  read a structured `RateLimit` `reset=` value as delta seconds only, so an epoch-form value (seconds or ms) that names the
  imminent window boundary became an expiry decades out and the depleted shared-bucket rollover confirmed (on main and on
  the first BH100 commit). Structured resets now go through the same epoch normalization as the legacy
  `RateLimit-Reset` / `X-RateLimit-Reset` headers (`resetExpiryMs`), so the rollover guard rejects. Pins: corpus
  `bh100-review-xff-ietf-epoch-reset-rollover-fp` and the epoch unit case (rollover rejects, far-future epoch twin
  confirms). Reviewer-authored pin: `bh100-review-xff-ietf-window-policy-no-reset-fp` (IETF `RateLimit-Policy: 2;w=1`
  with no reset member, rejects as missing evidence).

- Round 2 (fresh `claude-opus-5-5` session) approved both items and found one more pre-existing variant in the same
  helper: a 429 `Retry-After` HTTP-date with no zone (`Date.parse` reads it in host-local time) made the rollover verdict
  depend on the host TZ (it confirmed under a US zone, rejected under UTC). Retry-After dates now bind only as an
  IMF-fixdate that round-trips through `toUTCString()` (the `anti-abuse-parity.ts` idiom); anything else rejects as
  `xff_invalid_reset_header` (fail closed, including the obsolete RFC 850 / asctime forms). Pins: the zone-less unit
  case (rejects in every TZ, GMT twin confirms) and reviewer corpus case
  `bh100-review2-xff-ietf-list-epoch-ms-reset-rollover-fp` (list-form `t=` in epoch milliseconds, confirms on main).
- Round 2 residuals (pre-existing, not blocking): a server clock ahead by more than the 1 s skew margin with an
  epoch-form reset (a response `Date` cross-check could close it), and a spoofed arm landing within one network
  latency after the rollover.

- Round 3 (fresh `claude-opus-5-5` session): APPROVE. Confirmed (a)-(c) only add rejects (the epoch branch only moves
  the earliest expiry earlier), clean twins and the xff TP corpus still confirm, and every bh100 FP case rejects on head
  and confirms on main. Its asctime `Retry-After` variant confirms on main only on hosts west of UTC, so it is pinned at
  unit level (rejects in every TZ) rather than as a TZ-dependent corpus case.

- Round 4 (fresh `claude-opus-5-5` session): APPROVE. The kernel diff only adds rejects; no new accept path or seam
  change. Reviewer pin `bh100-review4-xff-spoof-arm-only-reset-rollover-fp` (confirms on main): the depleted rollover
  where only the post-rollover spoofed arm carries a reset. That reset bounds the fresh window, not the drained
  baseline window, so it must stay outside the rollover guard (baseline evidence only). It rejects as
  `xff_missing_reset_evidence`. modernSaas cases are not pinnable in `pin-signatures/`, so `rejectedByOneOf` pins the
  rejecter.

## Notes

- The non-depleted variant of the shared-bucket rollover was already rejected: with a baseline of at least 3
  entries the shared-bucket control lands at `spoof - 2*step`, never `lastRem - step`.
- Behavior change: a limiter that reports only limit/remaining (no reset, structured `reset=` or `Retry-After`)
  can no longer confirm this oracle. That is intended: without a window bound the trace cannot tell an XFF-keyed
  bucket from a natural rollover. The parity corpus twin keeps the reset-carrying legacy-header shape confirming.
- The parity corpus twin is non-depleted on purpose: the real `RequestBroker` in the parity harness honours a
  depleted `remaining=0` plus 60 s reset as a throttle. The depleted clean twin is pinned at the unit level.
- Residuals (pre-existing, not regressed; the kernel cannot tell them apart on its own trace): a token-bucket limiter
  whose reset reports time-until-full, a limiter that always reports a static far-future reset while its real window
  is shorter, and an unused `RateLimit-Policy` `w=` window (a declared `w=1` with `reset=60` still confirms). Bounding
  the expiry by the declared policy window is a follow-up hardening ticket.
