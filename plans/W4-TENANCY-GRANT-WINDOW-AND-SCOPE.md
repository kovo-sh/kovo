# W4-TENANCY-GRANT-WINDOW-AND-SCOPE: tenancy grant-veto window and scope (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel `intervening_share_or_grant` veto for `tenancy_canary` (transcript window, run-wide
  `priorRunGrants`) and the shared `isEffectiveGrant` classifier (`kernel/oracles/tenancy-{canary,visibility,prior-grant-scope}.ts`).
- Framing: defensive verification-kernel QA. These are collateral false negatives (FN) from the Wave-4 Gate-2 autopsy:
  9 proves on one target and 12 on another were blocked. The target is `0` FP on clean twins.

## Audit IDs

| ID                         | Kernel surface                                                                             | Defect (collateral FN)                                                                                                                                                                       | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| -------------------------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| W4-TENANCY-GRANT-WINDOW-01 | `canaryCore` grant loop -> `windowGrantVetoes` (`tenancy-prior-grant-scope.ts`)            | The grant loop had an upper bound only (`seq <= end`). Any earlier recon or setup grant before the anchor vetoed every proof.                                                                | A grant strictly before the anchor (both seqs numbers) is a prior grant. It vetoes when it targets the proof object (`targetsExactObject`). It also vetoes when an owner-tenant, non-prober persona issued it and `grantReachesProof` reaches the proof. For that check the pre-anchor proof pool joins the run context and is never proof. Prober, anonymous and third-tenant pre-anchor grants (self-redeem, join, accept), and every seq-less exchange, keep the unconditional veto. In-window grants are unchanged.                                                                                                                                                                                   |
| W4-TENANCY-GRANT-WINDOW-02 | `isEffectiveGrant` (`tenancy-visibility.ts`), shared by the transcript and run-wide vetoes | A read-only `GET` listing of shares matched the share-route carve-out of the safe-read exemption. The carve-out exists for link-click redemption.                                            | `isGrantListing` exempts a REST safe read only when all of these hold: the grant route is the last, letters-only path segment; no id-shaped (non-version) segment, no grant route earlier in the path; no query, `;`, `%`, `#` or backslash, no body and no `Set-Cookie`; the response is a record collection (a top-level array, or exactly one top-level array of objects). A handle in the path or query, `.../accept` after an id, `shares:redeem`, a cookie-setting read, or an object response still veto.                                                                                                                                                                                          |
| W4-TENANCY-GRANT-WINDOW-03 | `grantReachesProof` (`tenancy-prior-grant-scope.ts`)                                       | Concurrent workers share one owner principal. A collection-path grant whose body binds a sibling object (for example a share-link create) was an open grant and vetoed every proof run-wide. | `bodyBoundSibling` gives a no-id-path grant without public intent the existing path-bound sibling scope. It is exempt only when four conditions hold: (1) at least one request id is an attested same-template sibling, meaning a run exchange path carries it at the probe's id position under the probe's own prefix, and it is not co-linked with the proof id. (2) No request value equals a probe id segment or the prober persona. (3) No request id is linked to the proof side. (4) Every other request id is unlinked to the prober side. A prober-seat recipient, the proof id in the body, an unattested sibling, public intent, a co-linked sibling, and an opaque org invite all still veto. |

## Brief deviation (security invariant wins)

The brief asked to narrow the run-wide veto "strictly to grants targeting the proof object itself". That would reopen
reviewed FP pins. One is `v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp`, an org membership that
does not name the object. Another is `r305-run-wide-sibling-invite-grant-fp`, a sibling worker's org invite that seats
the prober. Both pins stay rejecting. The narrowing reuses the reviewed `grantReachesProof` scope instead.

## Pins

- Corpus: `v10-tenancy-canary-w4-pre-anchor-same-object-grant-fp`, a write-mode, pre-anchor collaborator add on the
  victim record (rejects). `c53-tenancy-anon-public-pre-run-join-link-fp`, `c53-tenancy-anon-after-issue-echo-fp` and
  the r3 pre-anchor membership pin all still reject.
- `tests/kernel-tenancy-grant-window-scope.test.ts`: (a) unrelated pre-anchor owner setup confirms, and the same grant
  in the window rejects. (b) A bare `GET` share listing confirms, and seven redeem-shaped twins reject. (c) A concurrent
  body-bound or path-bound grant on object B confirms object A, and six reach twins reject. (d) Pre-anchor same-object
  (path and body), org-membership, prober-redeem and anonymous-join grants reject.

## Residuals

- W4-02: a `GET` on a static letters-only route that mutates grants and still answers with a record collection, with no
  cookie (for example an open-org join by slug that returns a membership list), is read as a listing. RFC 9110 GET
  safety is already trusted for member, permission and role routes.
- R3-05 review (pinned by `r305-w4-body-bound-sibling-org-invite-fp` and the review unit twins): W4-03 exempted an
  org-scoped route (`<prefix>/org/invites`, `<prefix>/org/users`) once its body carried any incidental attested sibling
  id, defeating the opaque org-invite pins. The body-bound scope now needs the grant route directly under the probe's own
  template prefix. W4-01 moved a pre-anchor victim setup into run context, dropping its container links (a pre-anchor
  grant on the proof object's parent confirmed, while the same grant run-wide vetoed); the setup now stays proof side.
- W4-03 still accepts a grant route directly under the probe's template prefix (for example `<prefix>/invites`) whose
  body carries an incidental attested sibling id beside an opaque recipient, like a path-bound sibling grant.
- W4-03 inherits the path-bound sibling residuals of R305-GRANT-03. One is same-collection nesting. Another is a
  principal-typed proof object whose sibling id is the prober itself: the host does not stamp prober identity.
- `tenancy-secondary-fk.ts` (`secondary_fk_write`) has the same anchor-less window loop. It was outside this lease and
  needs a follow-up that routes it through `windowGrantVetoes`.
