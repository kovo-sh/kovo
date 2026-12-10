# C51-W0: observed auth custody facts, wire auth-sink grammar, HostFactLog custody + timing (audit ID ledger)

- Date: 2026-12-09
- Branch: `agents/c51-w0-custody-facts`
- Scope: new `src/server/core/http/auth-custody-facts.ts`, `src/server/boundary/auth/observed-custody-manifest.ts`,
  `src/server/core/budgets/run-safety-budgets-nonauthz.ts`, `src/server/host-fact-log.ts` (kernel, type-only import).
- Framing: defensive verification QA foundation for Council #51 Moves 3/4/5. Auth facts come from observed custody
  and protocol wire grammar, never from path wordlists or a defaulted login route. Clean twins stay at `0` FP.

## Audit IDs

| ID        | Surface                                        | Defect                                                                                                                                                          | Guard                                                                                                                                                                                                                                                                                                                            |
| --------- | ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C51-W0-01 | `HostFactLog` auth custody                     | The host fact plane had no place for what login custody proved (minting targets, IdP origins, attested principals, carriers, public routes).                    | `authCustodyFacts` option bound as the `HostAuthCustody` ADT (`observed` / `unobserved`). Facts must be deep-frozen, or the constructor throws. Facts carry digests and names only. Pins: `tests/auth-custody-facts.test.ts`.                                                                                                    |
| C51-W0-02 | `HostFactLog` exchange timing                  | Host-stamped `startedAt` / `endedAt` were loose optional numbers, so readers re-derived windows ad hoc and could accept a non-monotonic window.                 | `getExchangeTiming` returns the frozen `HostExchangeTiming` ADT: `windowed` (`startedAtMs` / `endedAtMs` / `durationMs`) or `unwindowed` with an explicit reason. No second input path; the existing stamps stay the only source.                                                                                                |
| C51-W0-03 | `core/http/auth-custody-facts.ts` wire grammar | No shared recognizer for RFC 6749 / SAML 2.0 auth sinks, so callers drifted toward path-segment wordlists.                                                      | `matchAuthWireSink` matches only on protocol parameters (single-valued, registered tokens, POST form bodies for token requests). A benign `/docs/auth/overview` never matches. One consolidated `PROTOCOL_ERROR_CODES` table holds the wire codes.                                                                               |
| C51-W0-04 | `core/budgets/run-safety-budgets-nonauthz.ts`  | The `anti_abuse_parity` burst floor and latency-escalation ratio were unregistered kernel literals. `RESPONSE_DIFF_MAX_TOKENS` sat outside the non-AuthZ table. | `MIN_DISTINCT_GUESSES` and `ANTI_ABUSE_LATENCY_ESCALATION` are registered here. The kernel keeps literal mirrors because purity forbids the import, and behavioral pins in `tests/auth-custody-facts.test.ts` hold the two equal. `RESPONSE_DIFF_MAX_TOKENS` moved here with an unchanged value; the facade still re-exports it. |

## Follow-ups (W1, outside this lease)

- Call `deriveObservedAuthCustodyFacts` from the login capture (`browser-session-auth-capture.ts`) and persist the
  facts beside the custody manifest.
- Bind the facts into the production `HostFactLog` (`app/kovo-scan-runtime-adapter.ts`).
- Route `anti_abuse_parity` latency through `getExchangeTiming`.
- Have the burst producer read `MIN_DISTINCT_GUESSES`.
