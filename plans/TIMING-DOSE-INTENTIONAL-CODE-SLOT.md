# TIMING-DOSE-INTENTIONAL-CODE-SLOT — whole-statement code slots never confirm `timing_dose`

Run 3 CWE-89 `FP_P0` Stream 2 (R3-05 kernel lane, stream `fix-timing-dose-intentional-code-slot`). An intentional SQL
query console executes whole caller-supplied statements by design; a bare sleep statement in its code slot passed
the dose-carrier gate and confirmed `timing_dose`.

| ID                                  | Change                                                                                                                                                                                                                                                                                                                                                                                                  |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TIMING-DOSE-INTENTIONAL-CODE-SLOT` | `timing-dose.ts`: required `TimingDoseInput.baselineCarrier`. Every dose carrier must extend it as a data literal: non-empty, edge-whitespace-free, clause-free (`booleanBaseClauseRejection`), a strict prefix of the invariant frame, and broken out of (not continued by word / call glue, or after a non-numeric word by blanks + word / call). Else `timing_dose_intentional_code_slot` (refuted). |
| `TIMING-DOSE-BASELINE-HOST-CARRIER` | `timing-dose-carriers.ts` `timingDoseBaselineCarrier` + `prove-timing-dose-settlement.ts`: the baseline is the decoded value of the handle-carrying arg in a host-recorded benign request (same method + path, no mint handle); none -> `missing_timing_dose_baseline` (`flash_suppliable`).                                                                                                            |

Corpus: `r305-timing-dose-sql-console-whole-statement-fp` (statement / empty / lone-keyword / call-glue / WAITFOR
baselines reject; numeric data-parameter twin confirms). Existing TP twins whose carrier was a whole-value call
(`pg_sleep(N)`, `avg(latency_ms) + sleep(N)`) now extend a data baseline (`1;...`).

Known residuals: a lone keyword baseline continued by a quote or comment opener; an expression console that accepts
a bare numeric baseline (`1` + `+sleep(N)`) is text-indistinguishable from a numeric data slot.
