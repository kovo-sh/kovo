# C51-W1 fix-forward: unbound auth custody is missing evidence (audit ID ledger)

- Date: 2026-12-10
- Source: post-merge seam review finding `pmr-dd42401c1358` (rule R6) on `agents/c51-w1-anti-abuse`.
- Scope: `src/server/kernel/oracles/anti-abuse-parity.ts` (confirmation kernel) and
  `src/server/verify/leads/reject-lattice.ts`.
- Framing: defensive verification QA. Probes are described by class only.

## Audit IDs

| ID               | Surface                                       | Defect                                                                                                                                                                                                                                                                                         | Fix                                                                                                                                                                                                                                                                                               |
| ---------------- | --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PMR-DD42401C1358 | `checkFields` / `controlLiveness` custody arg | With no host auth custody bound (`authCustody: null`), `checkFields` returned `principal_not_fixed` and `controlLiveness` returned false (`valid_control_failed`). Both are refutations, so lead escrow poisoned the lead as "target behaved safely" when the oracle never received its input. | `evaluateAntiAbuseParity` rejects unbound custody with `anti_abuse_custody_unbound` (missing evidence `host_auth_custody_facts`) after the control-mitigation check. The custody parameters are now non-nullable. The lattice classifies the code as `integrity` (hard drop, never a refutation). |

## Residual (open)

- The other `anti_abuse_*` runtime codes carry the oracle prefix, so the lattice never finds them and they fall to the
  unknown-code `refuted` default. For example, `anti_abuse_malformed_input` lands as `refuted` instead of `integrity`.
  A general prefix strip would also turn `throttled_429` into `glue`, so the fix needs a per-code decision.
- Pre-existing (not introduced by this fix; R3-05 review): with custody bound, `checkFields` accepts any fixed leaf that
  carries the attested principal. A burst can park the attested principal in a constant decoy field while the real
  identifier field rotates through unattested accounts (one guess each). If the control then logs into an unattested
  account, the oracle confirms, even though a per-account lockout would never trigger. The variants where a guess or the
  control reuses the attested principal still reject (pinned in `c10-fp-abuse-oob-r305i-pmr-origin-decoy-principal`).
  Closing it needs a structural way to bind the attested principal to the identifier the server used, with no
  field-name heuristics.
