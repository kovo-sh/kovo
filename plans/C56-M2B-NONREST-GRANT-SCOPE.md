# C56-M2B-NONREST-GRANT-SCOPE — non-REST `siblingAt`-parity grant scope

Council `c56` Deep Recall, Core Move M2b, kernel lane (R3-05). Stream `c56-k2-nonrest-grant-scope`.

## Problem

`grantReachesProof` (`tenancy-prior-grant-scope.ts`) exempts a run-wide owner grant on an unrelated sibling object only
through REST path geometry (`siblingAt` / W4-03 `bodyBoundSibling`). On tRPC / GraphQL / JSON-RPC / body-id apps the
proof object id lives in decoded arguments, never in a path segment, so every effective owner grant in the run vetoed the
proof as `intervening_share_or_grant` (27 late-stage vetoes in the C56 funnel).

## What landed

- `src/server/kernel/oracles/tenancy-prior-grant-nonrest.ts` (new, pure): `nonRestSiblingGrant`. It runs for a grant
  whose path carries no id, and for any non-REST grant (a non-REST path segment names a procedure). The caller still
  requires `!openGrant` (public intent, share / invite / publish segments) and no prober seat, and a sibling grant the
  prober side redeemed still vetoes (`grantRedeemed`). The grant is exempt only when every condition below holds:
  - the probe and grant decode unambiguously (`decodeSucceeded`);
  - the grant names no proof object id, and no request id is linked to the proof side;
  - some grant id `s` is positively attested by a substantive, same-origin run exchange. That exchange is bound
    (`bindEvidence`) to the probe's exact decoded operation (`opId`) and carries `s` in the exact argument slot that
    holds the proof object id. A parent container that appears only in another slot (`folderId`) or another op is no
    peer, so it vetoes;
  - the grant slot that carries `s` is in the probe slot's own operation namespace. This is the non-REST version of the
    REST "grant route under the probe's template prefix" rule (R3-05 review of W4-03, `org/invites`). A flat GraphQL
    root field, a `next-action` hash, or a batch has no namespace and fails closed;
  - `s` and the proof id are never co-linked by a run exchange whose path or decoded arguments carry either one;
  - every other grant id is a sibling or is unlinked to the prober side.
- `grantRedeemed` now also matches decoded operation arguments, because a tRPC GET `input` query carries the minted
  handle JSON-encoded. A too-deep argument walk counts as redeemed. This change only adds vetoes.
- Run-wide `priorRunGrants` stays fully intact.
- Typed grant provenance: `GrantProvenance` (`grantScope: 'in_window' | 'run_wide'`, `grantExchangeIds`):
  - `priorRunGrantVeto` stamps `run_wide` (shared by `tenancy_canary`, `tenancy_handle_squat`, `intra_tenant_rbac`);
  - `withGrant` stamps the `tenancy_canary` in-window grant veto and the `victimIssuedHandle` veto (`in_window` when
    the proof window holds the issuer, else `run_wide`);
  - `tenancy-canary.ts` changes by +1 net LOC (`canaryCore` length unchanged).

## Pins

- `tests/kernel-c56-nonrest-grant-scope.test.ts` covers:
  - TPs: a tRPC grant, and a namespaced GraphQL grant, on an attested sibling;
  - clean twins that still veto:
    - a parent container in the same op but another slot, or in another op;
    - an open `share` segment, and public intent;
    - a tenant-wide namespace;
    - a prober seat;
    - an unattested sibling, and one attested only by a 404;
    - a co-linked sibling;
    - a redeemed minted handle (and the unredeemed twin);
    - the proof id itself;
    - a flat GraphQL root field;
  - provenance stamps.
- `tests/parity/corpus/r305-c56-nonrest-parent-container-grant-veto-fp.json` is the rejecting FP: a closed tRPC
  `docs.update_permissions` on the parent folder id, attested only in `folderId`. Its signature is
  `tenancy_canary/intervening_share_or_grant`. With the grant rewritten to the attested-sibling shape, the full oracle
  confirms, so the case discriminates.

## Residual (follow-up)

- Flat GraphQL root-field grants (`shareDoc(docId:)`) stay vetoed: there is no structural namespace. They need
  SDL-typed slot attestation.
- `share` / `invite`-segment grants stay `openGrant` vetoes, as the spec requires. Only closed grants
  (`permissions` / `members` / `acl` / host-flagged) are scoped.
- Host rejects (`prove-round-state.ts tenancyVerdictResult`) surface only `reason`, not `evidence`, so
  `grantScope` / `grantExchangeIds` reach confirmed receipts and kernel callers only. Surfacing them in the rejection
  hint is out of lease.
