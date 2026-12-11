# BH77 bug hunt: an all-denied serial control never calibrates a conservation ceiling (audit ID ledger)

- Date: 2026-12-11
- Scope: confirmation-kernel `hydrateEconomicOperands` (`src/server/v8-oracle-hydrate.ts`), the host hydration of
  `controlDelta` for the v8 `economic_conservation` family. The evaluator `evaluateStateDeltaAndConservation`
  (`src/server/v8-oracle-families.ts`) is unchanged.
- Framing: defensive verification-kernel QA. The benign serial control is a calibration. It can only set a ceiling for
  the claim when it admitted at least one mutation. A control whose mutations were all denied measured nothing, so its
  delta is unknown, not zero (`0` FP on correctly serialized, rate-limited endpoints).

## Audit IDs

| ID                                  | Fingerprint                                                                        | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------------- | ---------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH77-ECONOMIC-DENIED-SERIAL-CONTROL | `src/server/v8-oracle-hydrate.ts:hydrateEconomicOperands:absent-baseline-as-delta` | The hydration guard `(qf === qb \|\| serialOk > 0)` emitted `controlDelta = 0` when every serial control mutation was denied (`SERIAL_DENY` 403/409/412/429) and the control readbacks therefore read the same quantity. `evaluateStateDeltaAndConservation` uses `controlDelta` as its only ceiling (`authorizedDelta` is never hydrated), so a later legitimate +1 on the probe arm of a rate-limited endpoint (control window used up by setup, probe run after the window reset) read as `1 > 0` and confirmed `conservation_violated`. The kernel twin already rejects this shape with `serial_twin_no_success`. | `controlDelta` is hydrated only when the serial control admitted at least one settled mutation (`serialOk > 0`). Settled means 200/201/204, the same set as the kernel twin's `SETTLED_SUCCESS`. An all-denied control leaves `controlDelta` absent, so the claim fails closed as `missing_authorized_delta_or_benign_control`. A 202 Accepted control mutation is unsettled and is no longer an allowed serial status, so it also derives no calibration (kernel `async_mutation_unsettled`; R3-05 review finding). An admitted control still calibrates when its quantity moved (a zero-effect control calibrates nothing; R3-05 round 3). |

Pins (each confirms on main and rejects after the fix, next to a confirming clean twin):

- Corpus `bh77-quantity-conservation-all-serial-control-denied-fp`: the control restock is denied (429), the control
  readbacks read qty 7 and 7, and the probe restock raises qty 7 -> 8. On main it confirmed. Now it rejects at
  `terminal_impact/v8_oracle_economic_conservation` (`missing_authorized_delta_or_benign_control`).
- Corpus `bh77-quantity-conservation-admitted-serial-control-tp` (clean twin): the control restock is admitted (+1) and
  the probe restock raises qty by 3, which still confirms `conservation_violated`.
- R3-05 review (`claude-opus-5-5`): corpus `r305-bh77-quantity-conservation-multi-denied-409-412-control-fp` (two
  denied control restocks, 409 then 412, then two legitimate probe restocks). Corpus
  `r305-bh77-quantity-conservation-async-202-control-unsettled-fp` and
  `r305-bh77-quantity-conservation-async-202-control-probe-200-fp` (the control restock is 202 Accepted, so its
  readbacks are equal and the queued job settles before the probe baseline). Round 2 added
  `r305-bh77-quantity-conservation-mixed-409-202-control-fp` (one 409 and one 202 in the control window) and
  `r305-bh77-quantity-conservation-partial-206-control-fp` (a single 206 control). All five confirmed on main and
  reject after the fix.
- R3-05 review round 3 (`claude-opus-5-5`): corpus `r305-bh77-quantity-conservation-settled-noop-control-fp`. The
  control restock is a settled 200 no-op (soft refusal, allowance used up), so its readbacks are equal and hydrated a
  `controlDelta = 0` ceiling. It confirmed before round 3. Guard: a settled control whose quantity did not move
  established no per-unit effect (kernel twin `serial_twin_no_unit_effect`), so `controlDelta` stays absent. This
  supersedes the earlier "including a zero observed delta" clean-twin behavior.
- `tests/conservation-readback-object-binding.test.ts`: at the hydrate boundary, 202 and every `SERIAL_DENY` status
  (403/409/412/429) hydrate no `controlDelta`. An admitted control still hydrates -1, and an admitted no-op control
  (quantity unmoved) hydrates none.

## Notes

- `controlSuccessCount` is still written next to `controlDelta` and still has no reader in the evaluator. Gating at
  hydration keeps one authoritative check, so no second evaluator-side guard reads it. Removing the dead field means
  editing `v8-oracle-families.ts`, which was outside this lease. Ticket that as a follow-up.
- `tests/kernel-mutation-fuzzer.test.ts` now forwards `v8OracleInput` like the parity pin and path-parity harnesses do.
  Without it, the corpus TP twin could not reach the v8 oracle.
- Residual (R3-05 finding 2, deferred, separate fingerprint): the control's starting quantity is never bound to the
  claim baseline. Scenario: a partly denied control runs at stock 1 (200, then 409), so `controlDelta = -1`. Stock is
  refilled to 10 and both probe sells are legitimate (-2), which still confirms. The kernel twin rejects this shape
  with `twins_start_state_mismatch`. The existing host-hydrated seat-quota TP in
  `tests/a2-universal-primitives.test.ts` depends on this shape: its control starts at 5 and its baseline is 6. So
  binding the start state is a calibration redesign, not part of this fix. Ticket it as a follow-up.
- Residual (non-blocking, matches kernel design): a partial 429 denial caused by timing (the control gets 200 then
  429, the probe gets two 200s in a fresh window) can understate the ceiling. The kernel twin also accepts a partly
  denied serial control as a ceiling.
