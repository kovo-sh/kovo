# C51-W1: R3-05 independent review of the custody-based `anti_abuse_parity` rewrite (audit ID ledger)

- Date: 2026-12-10
- Branch: `agents/c51-w1-anti-abuse`
- Scope: `src/server/kernel/oracles/anti-abuse-parity.ts` (confirmation kernel).
- Framing: defensive verification QA. The reviewer checked clean-twin `0` FP for the control-liveness and
  burst-homogeneity rules that replaced the regex mitigation tables. Probes are described by class only.

## Audit IDs

| ID        | Surface                                | Defect                                                                                                                                                                                                                                               | Guard                                                                                                                                                                                                |
| --------- | -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C51-W1-R1 | `controlLiveness` carrier differential | The burst sent an anonymous cookie in the auth-lifecycle namespace and the control did not. A locked-out control (soft-200 error or a redirect to a lockout page) then minted a fresh cookie with that name, and the oracle read it as a live login. | Request-state parity: the burst requests and the control must all omit the carrier. Only then does a minted carrier count. Pins: `c10-fp-abuse-oob-c51-anon-session-control` (`c51-anon-session-*`). |
| C51-W1-R2 | `homogeneousLeaf` request reflection   | A decaying counter in a vendor-named header or a string JSON leaf was accepted as reflection when its values matched an agent-chosen varying request field.                                                                                          | Reflection never applies to response headers or integer-valued leaves. Pins: `c51-counter-*-guess-coincident`.                                                                                       |

## Residual (open)

- Reflection still accepts a predictable non-integer server string when an adversarial worker deliberately copies it
  into a varying request field. Closing this needs an order-independent reflection witness, such as a host-permuted
  replay.
- Golden TP transcripts (`rate-limit-missing-*-tp`) carry no custody facts. They now reject with
  `anti_abuse_principal_not_fixed`, which is a recall regression from the author commit and not an FP.
