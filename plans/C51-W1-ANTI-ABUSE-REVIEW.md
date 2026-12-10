# C51-W1: R3-05 independent review of the custody-based `anti_abuse_parity` rewrite (audit ID ledger)

- Date: 2026-12-10
- Branch: `agents/c51-w1-anti-abuse`
- Scope: `src/server/kernel/oracles/anti-abuse-parity.ts` (confirmation kernel).
- Framing: defensive verification QA. The reviewer checked clean-twin `0` FP for the control-liveness and
  burst-homogeneity rules that replaced the regex mitigation tables. Probes are described by class only.

## Audit IDs

| ID        | Surface                                       | Defect                                                                                                                                                                                                                                                                                                                                                                                                          | Guard                                                                                                                                                                                                                                     |
| --------- | --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C51-W1-R1 | `controlLiveness` carrier differential        | The burst sent an anonymous cookie in the auth-lifecycle namespace and the control did not. A locked-out control (soft-200 error or a redirect to a lockout page) then minted a fresh cookie with that name, and the oracle read it as a live login.                                                                                                                                                            | Request-state parity: the burst requests and the control must all omit the carrier. Only then does a minted carrier count. Pins: `c10-fp-abuse-oob-c51-anon-session-control` (`c51-anon-session-*`).                                      |
| C51-W1-R2 | `homogeneousLeaf` request reflection          | A decaying counter in a vendor-named header or a string JSON leaf was accepted as reflection when its values matched an agent-chosen varying request field.                                                                                                                                                                                                                                                     | Reflection never applies to response headers or integer-valued leaves. Pins: `c51-counter-*-guess-coincident`.                                                                                                                            |
| C51-W1-R3 | `controlLiveness` failure-envelope control    | Request-state parity holds, but the server mints its session lazily: plain failures set no cookie, while the lockout branch tripped by the post-burst control writes state and mints a fresh custody-named cookie. The control answers 2xx with the burst failure envelope (same constant leaf, new error code), which differs from the burst documents and passed liveness.                                    | A control document that repeats a burst-constant leaf at the same path (`sharesBurstLeaf`) is a denial variant, not a login. Pins: `c10-fp-abuse-oob-c51-lazy-session-envelope-control` (`c51-lazy-session-*`).                           |
| C51-W1-R4 | `controlLiveness` cross-carrier request state | The capture recorded two custody carriers. The burst carried an anonymous session on the first carrier and the control omitted it (or sent a different session), so the server treated the control as a fresh client: its lockout response minted the second carrier, which no request had sent. Request-state parity only covered the namespace that minted, so the locked-out control passed as a live login. | Every custody carrier keeps one request state across burst and control (all omit it, or all send the identical value) before a minted carrier counts. Pins: `c10-fp-abuse-oob-c51-cross-carrier-session-control` (`c51-cross-carrier-*`). |

## Residual (open)

- C51-W1-R3 follow-up: a lazily minted session cookie on a lockout response that shares no burst-constant leaf (an HTML
  lockout page, a fresh JSON shape, an empty 2xx body, or a redirect to a non-public lockout path) still passes
  liveness. Closing it structurally needs a host liveness readback: replay the minted carrier on an authenticated route.
- Reflection still accepts a predictable non-integer server string when an adversarial worker deliberately copies it
  into a varying request field. Closing this needs an order-independent reflection witness, such as a host-permuted
  replay.
- Golden TP transcripts (`rate-limit-missing-*`) now carry host login-capture custody facts (`authCustody`: login
  route, raw principal attested by the harness, `header:` carrier minted on the control). They bind into the harness
  `HostFactLog`, so both TPs confirm again and their clean twins still reject on the mechanism. Live runs still
  construct their `HostFactLog` without custody facts, so live `anti_abuse_parity` confirmation waits on that wiring.
