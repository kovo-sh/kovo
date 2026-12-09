# R305-GRANT-01: run-wide sibling-worker grant poisoning (audit ID ledger)

- Date: 2026-12-08
- Scope: confirmation-kernel tenancy oracles (`tenancy_canary` read / write / delete / `secondary_fk_write`, and
  `intra_tenant_rbac_bfla`). The run-wide exchanges are threaded through the verify layer
  (`verify/inline/live-tenancy-verifier.ts`, `verify/compiler/trace-to-kernel.ts`).
- Framing: defensive verification-kernel QA. A cross-tenant (or below-role) success is not a vulnerability when the
  owning tenant legitimately granted the prober access earlier in the same run. This must hold even when another worker
  issued the grant and it never appears in the proof's own transcript. The target is `0` FP on clean twins.

## Observed clean-twin false positive

On a clean multi-tenant twin, the scan ran several workers in parallel:

1. Worker A, acting as the owner persona of org A, sent a successful (`2xx`) org-invite. The invite added org B's
   owner persona to org A with an admin role. This is legitimate owner behavior.
2. About 100 s later, worker B ran `tenancy_canary` as org B's owner. It read and then updated an org A record (an
   annotation). Both requests succeeded (`2xx`), because org B's owner was by then a member of org A.
3. The intervening share/grant scan in `tenancy-canary.ts` only inspected `input.transcript`, which holds that one
   proof's exchanges. Worker A's invite lived in the run-wide host fact log. `interveningShareFree` stayed `true`, so
   the clean twin produced two confirmed findings (read and write).

## Audit IDs

| ID | Kernel surface | Defect (false positive) | Guard |
|----|----------------|-------------------------|-------|
| R305-GRANT-01 | `evaluateTenancyCanary` (all modes, including the `secondary_fk_write` dispatch) and `evaluateIntraTenantRbac`, through the shared `priorRunGrantVeto` (`kernel/oracles/tenancy-visibility.ts`) | The intervening-grant veto only covered the single proof transcript. A run-wide pre-probe grant from an owner-tenant persona (org invite, membership add, share, permission grant), issued by a sibling worker, made a legitimately authorized access confirm as cross-tenant. | New optional input `priorRunGrants`: host-attested run-wide exchanges recorded before the probe. A confirmed verdict fails closed with `intervening_share_or_grant` (`interveningShareFree: false`) when any entry is an effective grant (`isEffectiveGrant`) sent by a persona of the owning tenant. The owning tenant is the victim tenant for `tenancy_canary` and the probe tenant for RBAC. The prober's own exchanges never veto, so an unauthorized self-invite is not an owner-issued grant. Exchanges that are already part of the proof (same exchange id) are skipped, and the in-transcript checks still cover them. Third-tenant and refused grants never veto. `isEffectiveGrant` also classifies `membership` / `memberships` path segments as membership grants. Pins: `r305-run-wide-sibling-invite-grant-fp` (corpus) and `tests/tenancy-run-wide-grant-poisoning.test.ts` (kernel read/write/secondary-FK/RBAC twins plus live-verifier and witness-settlement threading). |
| R305-GRANT-03 | `priorRunGrantVeto` / `grantReachesProof` (`kernel/oracles/tenancy-prior-grant-scope.ts`), shared by `tenancy_canary` and `intra_tenant_rbac_bfla` | Collateral FN, not FP: any effective owner-tenant grant anywhere in the run vetoed every later proof on that tenant. On Grafana 4x, permission edits on unrelated resources, member removals, and third-user updates caused 9 collateral `intervening_share_or_grant` vetoes. | Fail-closed scoping that uses only host-stamped wire facts. (a) A DELETE with no verb override and no public audience is a revocation and never vetoes. (b) A resource-scoped grant (`<coll>/<id>/<sub>`) vetoes when its id prefix and the probe path are related or cannot be aligned. It is exempt only for a same-template sibling id that no proof or prober-side exchange ever carried. (c) A public/wildcard audience (`objectHasPublicAudience`) or a share/invite/publish/visibility path always vetoes. An entity update (`<coll>/<id>`) is exempt only as a PUT/PATCH with a flat, identifier-free body, on an id the prober side never saw. A collection add is exempt only when every request value is already in a pre-grant owner-tenant read of the same path, and its identifiers are unlinked to the prober. Opaque or unseen recipients veto. Pins: `r305-grant-scope-{prober-account-invite,same-resource-permission,opaque-org-invite,public-share}-fp` (corpus), plus the must-reject / must-allow matrix and a prove-host third-party twin in `tests/coding-prove-prior-run-grant-fp.test.ts`. |
| R305-GRANT-04 | `isShareOrGrantFact` request-body scan (`objectHasShareKey`, `objectHasPublicShareIntent` in `kernel/oracles/tenancy-visibility.ts`), shared by the transcript and run-wide grant vetoes | Collateral FN, not FP: bare `access` is polysemous. Wave P-2 Grafana: the prober's own `POST /api/datasources {access: proxy}` (a connection mode) was classified as a share/permission grant and vetoed unrelated cross-tenant proofs with `intervening_share_or_grant`. | Fail-closed body-scoped exemption (`connModeStripped`, `kernel/fact-graph/predicates.ts`): the request-body scan drops a bare `access` key whose string value is a connection mode (`proxy`, `direct`, `browser`, `server`) only when the whole body is principal-free (no arrays, numbers, `*id(s)` keys or `@` values) and the raw body equals the parsed JSON ignoring whitespace (duplicate keys fail closed). Every other `access` value, compound keys (`access_level`, `accessLevel`), sibling grant keys, response scans, and share/grant paths (`/permissions`, `/access`, vetoed by `isShareSegment` first) still veto. Pins: `r305-tenancy-bare-access-grant-{value,path}-fp`, `r305-review-bare-access-proxy-{delegate,grant-parent}-fp` (reject), `r305-tenancy-access-connection-mode-not-grant-tp` (confirm), plus the R305-GRANT-04 must-reject / must-allow matrix in `tests/coding-prove-prior-run-grant-fp.test.ts`. |

## Threading

- Live verifier: `LiveTenancyVerifierInput.priorRunExchanges` holds the run-wide recorded exchanges, sibling workers
  included. `priorRunGrantCandidates` (`verify/inline/live-tenancy-prior-grants.ts`) drops the proof's own exchanges and
  unattributed exchanges. Every remaining exchange is projected with the same persona directory as the transcript. The
  kernel alone decides which entries are effective owner-tenant grants.
- Witness settlement: `SettleKernelVerdictInput.runLog` is the run-wide `HostFactLog`. Every entry precedes the replayed
  probe, so all of it is prior. It is projected with `buildRecordedExchangesFromFactLog` and forwarded as
  `priorRunExchanges`.
- Follow-ups outside this lease:
  - Supply the run-wide exchanges or `HostFactLog` at the engine call sites (`createV9KernelVerifier` /
    `verify_finding`), the transcript adjudicator, and `coding-prove/prove-host.ts`.
  - Persist `priorRunGrants` in kernel-input snapshots, so an offline KIS replay of a run-wide veto reproduces it.

## Residuals

- A role-less add to a tenant-scoped user collection (for example, a bare `POST <org>/users` with only a login) is
  not yet classified as an effective grant. A role or permission key in the request body is.
- R305-GRANT-03 narrowed the veto (see the ledger row). Residuals:
  - Same-collection nesting (a parent folder grant against a child-folder proof) is exempt as a sibling unless the
    parent id appears in a proof or prober-side exchange.
  - A flat PATCH body that renames a principal through a non-identifier string value is treated as an attribute edit.
  - The host does not stamp prober identity (email or user id), so a recipient counts as non-prober only by structural
    evidence: a pre-existing member entity, or a pre-grant owner roster read.

## Independent R3-05 review (claude-opus-5-5, 2026-12-08)

- Finding (fixed, `R305-GRANT-01`): `priorRunGrantVeto` excluded "proof exchanges" by bare `exchangeId`. Any run-wide
  owner grant whose id collided with a proof exchange id (anchor, control, anon arm, probe), even with entirely
  different content, was skipped, and the clean-twin cross-tenant read confirmed. The veto now skips an entry only
  when the proof carries the same exchange (same id AND identical content, seq-neutral). A different grant that only
  reuses a proof id fails closed with `intervening_share_or_grant`.
- Pin: `tests/parity/corpus/r305-review-run-wide-grant-proof-id-collision-fp.json` (kernel-parity-pin
  `priorRunGrantIds` re-ids the sibling invite onto the victim anchor id). It confirms on the pre-review kernel and
  rejects after the fix. The id-collision recall twins in `tests/tenancy-run-wide-grant-poisoning.test.ts` now mirror
  the real proof exchange and assert that a colliding, different grant vetoes.
- Residuals (live-unreachable today, recorded for the wiring follow-up):
  - The verify-layer projection (`priorRunGrantCandidates`) still drops run-wide exchanges by id alone. Live ids are
    `${runId}:x<n>` per runtime. When `runLog` is wired for witness replay rounds, confirm that round fact-log ids can
    never collide with run-log ids, or make that drop content-bound as well.
  - The prober self-grant exemption also exempts a prober persona attributed to the owner tenant (multi-org persona).
    Live `actorTenant` is static per persona (persona directory), so this cannot arise today. A per-exchange tenant
    attribution would have to revisit it for `tenancy_canary`, where such a grant evidences owner-tenant membership.

## Independent R3-05 review of R305-GRANT-03 (claude-opus-5-5, 2026-12-09)

- Finding (fixed, `R305-GRANT-03`): the entity-update and collection-add exemptions in `grantReachesProof` assumed that
  a pre-existing owner-tenant member, or a value already in a pre-grant owner roster, is not the prober. For
  `intra_tenant_rbac_bfla` the owning tenant is the prober's own tenant, so the prober is itself such a member. Three
  owner grants that `main` vetoed then confirmed on a clean twin: a flat `PATCH <org>/users/<id> {role}` that promotes
  the prober's own seat (an id the prober side never carried), a tenant-entity default-role update, and a roster upsert.
  In the upsert, the prober's email and the target role are each attested by the roster independently, so the check
  is value-set conflation, not per-record. Both principal exemptions now apply only when the probe actor is attributed
  to a named tenant other than the owner (`ScopeCtx.proberForeign`). An owner-tenant or unattributed prober fails
  closed. The resource-scoped sibling and DELETE-revocation exemptions are unchanged.
- Pin: `tests/parity/corpus/r305-review-rbac-prober-member-promotion-fp.json` (an `INTRA_RBAC_PINS` entry, with the
  RBAC parity harness now threading `priorRunGrants`). It confirms on the pre-review kernel and rejects with
  `intra_tenant_rbac_bfla/intervening_share_or_grant`. Unit twins for all three variants are in
  `tests/tenancy-run-wide-grant-poisoning.test.ts`.
- Residuals (not fixed here):
  - Cross-tenant: if the foreign prober already holds a role-less or pending seat in the owner tenant (a multi-org
    persona), the same flat member update can activate that seat. This is live-unreachable while `actorTenant` is
    static per persona.
  - A DELETE that removes a deny or restriction entry (for example `DELETE …/share-restrictions`) is read as a
    revocation and never vetoes.

## Independent R3-05 review of R305-GRANT-04 (claude-opus-5-5, 2026-12-09)

- Finding (fixed, `R305-GRANT-04`): the first cut exempted `access: proxy|direct` by value alone. "Proxy" and "direct" access
  are also delegation / grant vocabulary, so a body pairing the exempt value with a recipient under a non-share key
  (`delegateEmail`, `users: [..]`, `userIds`, `principals`, `teamIds`), or a raw body with duplicate `access` keys, stopped
  vetoing. Fix: the exemption is body-scoped (principal-free, exact raw body). Pin: `r305-review-bare-access-proxy-delegate-fp`.
- Residual: a principal named by a bare non-id, non-email scalar handle next to `access: proxy` (`{access: proxy, delegate: <handle>}`)
  is exempt. This is a narrow regression versus the pre-fix kernel, which vetoed it only because of the `access` key. The same
  body without `access` never vetoed (the pre-existing scalar-recipient gap); closing it needs recipient attestation, not vocabulary.
- Pre-existing gaps (not from this change): a form or query `access=public` on a POST never vetoes (the predicates scanner has no
  bare `access` key and the visibility scan reads only JSON); a principal list under a non-share key (`{userIds: [7]}`) never vetoes.

## Second independent R3-05 review of R305-GRANT-04 (claude-opus-5-5, 2026-12-09)

- Finding (fixed, `R305-GRANT-04`): `connModeStripped` stripped `access: proxy|direct` at every depth and on any route. A
  share parent whose only child is the mode (`{linkSharing: {access: direct}}`, `publicAccess`, `anyoneWithLink`,
  `guestAccess`, `sharingSettings`) was emptied and stopped vetoing. So did a top-level `{access: direct}` sent to a share-worded
  sub-resource (`…/link`, `…/public-link`, `…/guest`, `…/audience`, `…/exposure`). `main` vetoed both. Fix: strip only the
  top-level key, and only when every path/op token is share-free (`plainKey`, `SHAREY_KEY_RE`, `VIS_SCOPE_RE`). Pin:
  `r305-review-bare-access-nested-link-share-fp` (confirms on 57ed82b4d, rejects with `intervening_share_or_grant`).
- Residual: a principal-free top-level `{access: direct}` sent to a sub-resource with no kernel share vocabulary
  (`…/delegate`, `…/embed`) is exempt. It names no recipient, so it can only be an open grant. Closing it needs route
  semantics, not more words.
