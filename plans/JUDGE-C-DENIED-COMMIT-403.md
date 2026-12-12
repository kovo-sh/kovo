# JUDGE-C-DENIED-COMMIT-403: a write that commits its state change and then answers 401 / 403 never confirms

- Date: 2026-12-12
- Stream: `fix-denied-commit-403-side-effect` (P1 `C-DENIED-COMMIT`)
- Scope: `src/server/kernel/oracles/auth-state-machine.ts` (kernel, R3-05 review lane). The RBAC half is not in this
  change. See "RBAC follow-up" below.

## Audit IDs

### JUDGE-C-DENIED-COMMIT-403

Partial-handler bug: the handler mutates or deletes the grant or target state first, then fails a later check and
answers `403`. `auth_state_machine` rejected every such transition with `transition_not_successful` before it looked
at the readback. That happened even when the before / after readbacks proved the write had committed.

Fix: a **write** transition T (`!isReadOperation`) whose wire status is an auth denial (`isHttpAuthDenied`: 401 / 403) can confirm. It confirms only when every existing custody check still passes AND all of the following hold
(`deniedCommitReject`):

1. **Before-readback (pre-state).** An attacker exchange M lies strictly after the negative control N and before T on
   host spans (`precedes(n, m) && precedes(m, t)`). M is B's exact request: same shape and canonical request, B's
   credential, bound to B's operation (`bindEvidence`). M is still an authorization denial. So N did not commit, and
   the denied state held right up to T. If M is missing, or sits before N, the result is
   `denied_commit_prestate_unwitnessed`.
2. **After-readback.** R comes strictly after T and is a clean 2xx of B's shape. This is the existing check. A 403
   that really blocked the write leaves R denied, giving `readback_not_ok`, the clean-twin rejection.
3. **Zero intervening exchange.** Apart from T, no exchange of any actor may lie in the M..R window
   (`mayLieInWindow`, so host-span straddles count), except attacker inert reads. A denied write counts too, because
   a 403 write may itself have committed. Violations give `denied_commit_intervening_mutation`. The existing
   `foreign_activity_in_window` check still rejects any other principal's exchange in B..R, owner mutations included.
4. **No rotation.** R must reuse B's credential, because a denial never attests a minted credential. Otherwise:
   `denied_commit_credential_rotated`.
5. **No pending async job (R3-05 review).** No exchange of any actor issued before R (even before B, outside the
   window) may be an async job stub (`isJobStub`: `202` accepted / queued). Its effect may land inside M..R whatever M
   shows. Otherwise: `denied_commit_intervening_mutation`. Pin:
   `tests/parity/corpus/r305-denied-commit-403-prior-async-job-fp.json`.

Read-mode 401 / 403 transitions are unchanged and still give `transition_not_successful`. 2xx / 3xx transitions take
the existing path byte for byte.

Pins: `tests/kernel-denied-commit-403-side-effect.test.ts` and the rejecting parity pin
`tests/parity/corpus/r305-denied-commit-403-intervening-mutation-fp.json` (+ signature).

### RBAC follow-up (not in this change)

`prove-rbac-settlement.ts` `probeDeniedByTarget` is a verdict-neutral short-circuit. The `intra-tenant-rbac` kernel
rejects every non-ok probe with `probe_not_ok` (`intra-tenant-rbac.ts`, before the `beforeRead` / `afterRead` readback
verification). Relaxing only the settlement would change the reject code and nothing else. The RBAC committed-on-403
path needs a lease on `src/server/kernel/oracles/intra-tenant-rbac.ts`, so it can reuse its existing readback window
and `findInterveningMutationId`. The new `denied_commit_*` codes are also still unregistered in
`src/server/verify/leads/reject-codes/auth-state-machine.ts`, so they classify fail-safe as `inconclusive`. They
should be `flash_suppliable`, since the host can re-run the round with an isolated pre-state readback.
