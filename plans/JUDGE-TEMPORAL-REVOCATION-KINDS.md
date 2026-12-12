# Judge Pack 20261212T100805Z P0: temporal revocation kinds (audit ID ledger)

- Date: 2026-12-12
- Scope: the `temporal_revocation` `same_surface_reuse` oracle (`kernel/oracles/temporal-revocation.ts`), the v8
  `revoked_credential_reuse` family check (`v8-oracle-families.ts` `evaluateTemporalRevocation`), the prove
  settlement (`verify/coding-prove/prove-temporal-revocation-settlement.ts`) and the `--dry-run` settlement gaps.
- Framing: defensive verification-kernel QA. A revoker-issued revocation confirms only on a host-witnessed revocation
  state plus the anonymous negative control (`0` FP on clean twins).

## Audit IDs

| ID                              | Surface                          | Gap                                                                                                                                                                                                          | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| JUDGE-TEMPORAL-REVOCATION-KINDS | `same_surface_reuse` kinds       | Only `logout` / `token_revoke` / `password_reset` settled. An admin disabling an account or an owner revoking a grant / share (another principal revokes) could never confirm, even with a witnessed effect. | New kinds `account_disable`, `grant_revoke` and `share_revoke`. Each must be issued by another authenticated principal (`revocation_event_not_issued_by_revoker`). `account_disable` keeps the 401 effect, because a 403 is a role downgrade. That 401 must sit on an account-scoped surface: no resource id, the baseline's origin, and the baseline's own request headers. A resource- or tenant-scoped 401 is a membership change (`revocation_effect_not_account_scoped`). A grant / share revocation accepts a 401 / 403 / 404 refusal of the revoked target, and also needs the extra witnesses listed below.                                                                                                                                                                                                                                                                                                    |
| JUDGE-TEMPORAL-REVOCATION-KINDS | grant / share revocation witness | With the binding still live, an anonymous control alone cannot tell grant-derived data from authenticated-public, self-owned, or independently granted data.                                                 | The revoker's witnessed `grantEvent` (acknowledged, state-changing) must sit between a `preGrantControl` and the baseline. The pre-grant control is the identical baseline request (surface, body, every non-rotating header, same binding), refused 403 / 404 with a status unlike the anonymous control, so a pre-login 401 never counts. EVERY dynamic id of the revoked target (UUID / numeric / long hex, per the shared `normalizePathTemplate`) must also name the grant, the revocation and the replayed surface (`grant_resource_unbound`). A `DELETE` of the target itself counts as a deletion (`revocation_deleted_revoked_target`). A retained leaf must be served by the revoked target, be absent pre-grant and not be echoed by the refusal (`retained_leaf_not_from_revoked_grant`). Other codes: `grant_witness_missing` / `pre_grant_control_not_bound` / `_not_refused` / `grant_event_not_bound`. |
| JUDGE-TEMPORAL-REVOCATION-KINDS | v8 `revoked_credential_reuse`    | The revocation event had to be 2xx, so a form POST acknowledged with a PRG 302 / 303 was rejected as `revocation_event_not_confirmed`.                                                                       | A 2xx or 3xx (`isRedirect`) acknowledgement. The revocation itself is still proven by the same-request base 2xx -> primary 401 / 403 flip (`revocation_event_not_a_revocation`). No net line growth in `v8-oracle-families.ts`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| JUDGE-TEMPORAL-REVOCATION-KINDS | settlement + `--dry-run`         | Settlement cast any `revocationKind` string to the kernel type, and the dry run only checked that the key was present.                                                                                       | The kernel exports the closed `REVOCATION_KINDS` / `isRevocationKind`. Settlement rejects an unknown kind (`unknown_revocation_kind`) before sealing any arm. The `--dry-run` settlement gaps flag an unknown `--args` or literal `revocationKind` value (fail closed). Settlement threads the optional `role:'preGrantControl'` arm.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

## Pins

- `tests/temporal-revocation-extended-kinds.test.ts` covers:
  - TPs: grant and share revocations, and an admin disable acknowledged with a 302.
  - The enforced-revocation clean twin.
  - FP variants: a 403 role-downgrade effect, a self-issued disable, a missing anonymous control, missing grant
    witnesses, a pre-grant control that succeeded, was pre-login, was re-planed or was mis-ordered, and an unbound grant.
  - The independent review bypasses B1-B4: an independent grant while only another resource is revoked, the
    principal's own profile and history, and an org-membership removal labelled as an account disable.
  - The v8 PRG acknowledgement, and unknown kinds in settlement and `--dry-run`.
- Corpus `r305-temporal-revocation-unwitnessed-disable-fp`: all of these reject (`confirmed: false`):
  - an unwitnessed or 403-only disable;
  - a missing anonymous control;
  - a self-issued disable;
  - an org-membership removal labelled as a disable;
  - a grant revocation without its grant witnesses.

  The admin-disable clean twin confirms.

## Notes

- A fresh-session adversarial pass before hand-off (not the R3-05 sign-off) reported B1-B4 against the first draft,
  which had only a pre-grant refusal and the retained-leaf check. The grant event, the authenticated pre-grant status,
  the resource-id tie and the disable-scope veto close them. Each now has a regression pin.
- A second fresh-session pass reported seven more bypasses. Three were coincidental-token matches: the grantee id, a
  numeric API version, and a parent resource. Four were org-membership removals selected by header, session,
  subdomain or slug. The all-target-ids tie, the target-delete veto and the account-scope rule (no ids, same origin,
  the baseline's headers) close the token, header and subdomain variants. Each has a pin.
- OPEN for the R3-05 reviewer: an org removal whose 401 surface is session-implied (`/api/workspace/settings`) or
  slug-named. That is the same residual class the existing `logout` kind already carries (a self-issued "leave
  workspace" labelled `logout`). Closing it needs an account-level witness that a membership change never produces,
  e.g. the revoked principal's fresh credential issuance refused after the revocation, with lockout ruled out.
- Grant / share residuals:
  - A target whose only id is the grantee's own id.
  - A deletion through a non-`DELETE` verb.
  - A pre-grant 403 with another cause (unverified email, plan limit) that clears in the same window.
- Residual recall limits:
  - Resource ids that the shared normalizer does not fold (short alphanumeric hashids, slugs) cannot satisfy the
    grant resource tie, so those grant / share revocations fail closed.
  - An org removal on a slug-named org is not caught by the disable-scope veto. That is the same residual class as a
    self-issued "leave org" labelled `logout`.

- Not lifted: the v8 primary check stays 401 / 403. A 404 primary for any `credentialKind` would also accept a
  deleted resource as a revoked credential. Grant / share revocations with 404 targets settle through
  `same_surface_reuse`, where the pre-grant and target-data witnesses bind the 404 to the revoked grant.
- `oracle-spec-v8-rows.ts` (outside this lease) still lists `logout | token_revoke | password_reset` in the
  `revocationKind` param summary and does not name `preGrantControl`. The settlement and dry-run hints list every kind.
