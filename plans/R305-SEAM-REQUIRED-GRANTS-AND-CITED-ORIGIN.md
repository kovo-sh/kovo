# R3-05 kernel hardening: required run-wide grants and cited-origin parity (audit ID ledger)

- Date: 2026-12-09
- Scope: confirmation-kernel `tenancy_canary` input seam (`kernel/oracles/tenancy-canary.ts`) and the `conserved_balance`
  / `auth_bypass` receipt rules in `proof-receipt.ts`.
- Framing: defensive verification-kernel QA. The goal is `0` FP on clean twins and `SEAM-ADT-AUDIT: a`: no caller
  can silently omit a veto input.

## Audit IDs

| ID | Kernel surface | Defect (false positive) | Guard |
|----|----------------|-------------------------|-------|
| R305-GRANT-02 | `TenancyCanaryInput.priorRunGrants` (follow-up to R305-GRANT-01) | The field was optional, so any host or adapter that built the input without it (for example `planSecondaryFkSettlement().kernelInput()`, which relied on its caller spreading the grants afterwards, or the KIS replay hydrate, which never recorded them) silently disabled `priorRunGrantVeto`. | `priorRunGrants` is now a required member. The verify projections (`priorRunGrantCandidates`, `provePriorRunGrants`) always return an array, `[]` meaning "no run-wide log". `SecondaryFkSettlementPlan.kernelInput(priorRunGrants)` takes the grants as a required argument. The KIS snapshot captures the grant ids as `claims.priorRunGrants` and hydrates them back; legacy snapshots hydrate to `[]`. Pin: `r305-run-wide-sibling-invite-write-grant-fp` (write-mode sibling owner invite in `priorRunGrants` rejects with `intervening_share_or_grant`; clean twin `v10-tenancy-canary-cross-tenant-write-tp`). |
| R305-ORIGIN-01 | `verifyConservedBalanceReceipt` and the `auth_bypass` dispatch in `verifyReceipt`, which covers both `verifyMissingAuthenticationReceipt` (CWE-306) and `verifyAuthBypassReceipt` (Shift-Left R4 Lens 04 P1) | Neither rule compared the host-stamped `origin` of the cited exchanges with `receipt.target.origin`. Burst parity only checked bursts against each other, and auth_bypass checked nothing. A consistent proof recorded against origin B therefore confirmed for a receipt claiming origin A, as did a single off-origin baseline readback or serial control. | `rejectOffOrigin`: every cited exchange whose host-stamped origin is present and differs from the normalized receipt target origin rejects. This matches the existing OOB, timing and webhook receipt rules. Pins: `r305-lens04-conserved-balance-cross-origin-cited-fp`, `r305-lens04-auth-bypass-cross-origin-cited-fp` and `r305-lens04-missing-auth-cross-origin-cited-fp` (clean twins `race-conserved-balance-tp`, `auth-bypass-header-tp` and `missing-auth-upload-persisted-tp`), plus `tests/proof-receipt-cited-origin.test.ts` (any single off-origin cited exchange rejects; normalized same origin confirms). |

## Independent R3-05 review (claude-opus-5-5, 2026-12-09)

- Finding (fixed in the same stream): the cited-origin rule first lived only inside `verifyAuthBypassReceipt`. CWE-306
  receipts are answered earlier by `verifyMissingAuthenticationReceipt`, so a fully cross-origin missing-authentication
  proof still confirmed. The rule now runs once at the `auth_bypass` dispatch, ahead of both verifiers.
- Reviewer bypass pins: `r305-review-auth-bypass-scheme-flip-both-arms-fp` (control and probe agree with each other, but
  the scheme differs from the target) and `r305-review-conserved-balance-off-origin-readbacks-fp` (only the balance
  readbacks are off-origin). The pre-change kernel confirms both; both now reject.

## Second independent R3-05 review (claude-opus-5-5, 2026-12-09)

- No defect found. The kernel diff adds two reject paths (`rejectOffOrigin` at the `auth_bypass` dispatch and in
  `verifyConservedBalanceReceipt`, after the boundary check that every cited id exists) and makes
  `TenancyCanaryInput.priorRunGrants` required at the type level. The rest of `proof-receipt.ts` is whitespace only
  (checked with a token-level word diff). The receipt target origin is schema-normalized http(s), so an unparseable
  entry origin normalizes to `''` and still rejects.
- Bypass pin: `r305-r2-missing-auth-guard-only-host-alias-fp`. Only the cited denied-sibling guard is off-origin (a
  host-alias spelling with the same scheme and port). Control/probe parity in `verifyMissingAuthenticationReceipt` does
  not cover it, so the pre-change kernel confirms; HEAD rejects. A probe-only off-origin variant was already rejected
  before this change (`operation_mismatch`).
- Recall note (not an FP): receipts that legitimately cite exchanges from more than one origin (for example a separate
  auth host) now reject for these rules, the same as OOB, timing and webhook.

## Residuals

- The verify layer can still pass an empty run-wide log. `LiveTenancyVerifierInput.priorRunExchanges` and
  `SettleKernelVerdictInput.runLog` are optional; when they are absent the kernel receives `priorRunGrants: []`. The
  transcript adjudicator (plane-1 verify, oracle tool handlers) never threads run-wide exchanges. The kernel boundary is
  now explicit, but those callers need a required run-log port (follow-up stream).
- Cited exchanges whose host-stamped `origin` is empty or missing are skipped, matching the OOB, timing and webhook
  rules. The host fact log's hydrate paths can produce an empty origin.
- `IntraTenantRbacInput.priorRunGrants` is still optional. Making it required touches the RBAC host callers and is out
  of scope for this stream.
