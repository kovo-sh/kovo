# C-SNOWFLAKE: admit high-entropy all-digit snowflake baseline ids, keep numeric collisions rejected

- Date: 2026-12-12
- Scope: `src/server/kernel/oracles/tenancy-secondary-fk.ts` `isValidBaselineObjectId` (shared baseline-id
  predicate; callers: `tenancy-secondary-fk`, `tenancy-canary`, `tenancy-context-swap`, `boundary-witness`,
  `protocol-state-mass-premise`, prove-host baseline settlement). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. The predicate rejected every all-digit baseline id to keep coincidental
  numeric collisions (small integers, counters, epoch timestamps) out of the cross-tenant proof. That also rejected
  64-bit snowflake ids (18-19 digits), so secondary-FK proofs against apps keyed by snowflake ids always failed with
  `baseline_id_invalid` (a false negative).

## Audit IDs

| ID                           | Surface                                             | Defect                                                                                                                    | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-SNOWFLAKE-SECONDARY-FK-IDS | `tenancy-secondary-fk.ts` `isValidBaselineObjectId` | Blanket `/^\d+$/` reject dropped high-entropy snowflake ids (false negative on secondary-FK writes keyed by numeric ids). | `isSnowflakeDigitId`: an all-digit id is admitted only when it has >= 15 digits (longer than 10-digit epoch seconds and 13-digit epoch ms), no leading zero, no `000` tail (ms-scaled epoch in µs/ns), >= 6 distinct digits, and no digit over 45% of the string, on top of the existing period / distinct-char checks and every downstream foreign-owner / anti-echo / publicness gate. `tests/kernel-secondary-fk-snowflake-ids.test.ts`; corpus `r305-secondary-fk-epoch-ms-and-small-int-fp` (`secondaryFkPins`: 9 rejecting ids + confirming 19-digit twin). |

## Notes

- The admit rule fails closed: the only effect is to admit some all-digit ids that the old rule rejected. Short
  integers, epoch s/ms, zero-padded integers and degenerate digit strings still fail `baseline_id_invalid`. A real
  snowflake that happens to end in `000` (about 1 in 1000) stays rejected; that is an accepted false negative.
- No existing corpus case carries an all-digit id of 15 or more digits, so no existing verdict moves.
- R3-05 review: an all-digit id above 2^53 that equals its own double rendering (`String(Number(t)) === t`) is rejected.
  A JSON number leaf that large parses lossily, so roughly 256 distinct wire ids render to that one string, and an
  attacker's adjacent own-team id would otherwise match the victim FK. Pinned by
  `r305-secondary-fk-lossy-double-snowflake-fp`.
