# COHORT-B-N3-HTML-PEER-OWNER-EXCLUSIVE: admit peer HTML PRG object binding only with an owner-exclusive denial witness

- Date: 2026-12-12
- Stream: `fix-cohort-b-n3-html-peer-owner-exclusive` (kernel lane, R3-05 review required).
- Decision: human-approved `DECISION: COHORT-B-N3-HTML-PEER: a`.
- Scope: `src/server/kernel/oracles/tenancy-created-id.ts` (behavioral wiring) plus the new sibling
  `src/server/kernel/oracles/tenancy-peer-denial-witness.ts` (witness predicate; the created-id file was at 778/800 lines).
  `scripts/kernel-manifest.json` is regenerated for the new kernel file (`gen-kernel-manifest.ts --write`).
- Framing: defensive verification-kernel QA (`tenancy_canary` `read`, same-tenant `peerIsolation`). Clean twins keep `0` FP.

## Problem (Cohort B 2-strike N3)

`7b75a595d` (C62 W0 K2a peer soundness) stopped every same-tenant peer claim from using the server-rendered PRG / HTML-seed
bindings. The reason: an owner HTML page that shows the canary may be a team-visible view served to every member. This
lost on-wire HTML-peer hits (PyDiCI `VULN-002` / `004`). In those, the canonical owner page refuses the teammate with a
`403`, but a secondary HTML surface serves the owner's record to that teammate.

## Change

| ID                                    | Surface                                                                                          | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Pin                                                                                            |
| ------------------------------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| COHORT-B-N3-HTML-PEER-OWNER-EXCLUSIVE | `nonEchoingCreatedBinding` -> `prgHtmlReadBinding(…, peer)` -> `ownerExclusiveDenials` (sibling) | A peer `read` may now reach `prgHtmlReadBinding`. It binds only when `ownerExclusiveDenials` returns >= 1 witness. (a) The PRG binding's own floor still applies: a fresh server-minted id, and an owner lineage `2xx` HTML readback of the canonical path echoing the canary. (b) Host-ordered between the create and the probe (`precedes`, never `seq` alone), the prober (persona + tenant of the probe) reads that exact canonical path, with no query, escape or fragment, on the create's origin and the probe's own broker credential fingerprint. The read is bound (`bindEvidence`) to the owner readback's decoded operation and origin. It gets a strict HTTP `401` / `403` (`isHttpAuthDenied`) whose response names neither the canary nor the id. (c) The probe is a different, object-addressed surface: `addressesByPath` with a static tail, or `addressesByAlias`; never the canonical path itself. The `collection` (query-id / tenant-selector) bindings stay closed to peers. Fail closed if any non-owner principal (a teammate, the prober, or anonymous) was ever served a `2xx` on the canonical path. `foreignSighting` now runs for peer path probes as well and skips only the witness exchanges (a denied read never showed the id). Every later peer gate still runs: E1 / E2, peer baseline, `assessPeerIsolation`, window. | `tests/kernel-cohort-b-n3-html-peer.test.ts`, `r305-cohort-b-n3-html-peer-unrelated-denial-fp` |

Write / delete stay unchanged for peers (`htmlSeedPathBinding` and `prgHtmlWriteBinding` stay non-peer). The approved rule
is a read witness, and a peer write never proves its mutation through `made.holds` (`tenancy-canary.ts`).

## Clean twins (all reject `victim_object_binding_missing`)

- No peer control on the canonical URL (the `7b75a595d` floor).
- Team-visible canonical page: the peer is served `200`, with or without the canary. Also a `403` followed by a `200`.
- A teammate or anonymous principal is served the canonical page `2xx`.
- Anonymous-only `401` on the canonical URL.
- A `403` on an unrelated or sibling URL (`/admin/`, `/requests/43`, `/requests/42/edit`, `/requests/42?tab=audit`). This is pinned as
  `r305-cohort-b-n3-html-peer-unrelated-denial-fp`, whose clean twin with the `403` moved onto `/requests/42` confirms.
- A denial for another same-tenant persona, or on a credential fingerprint other than the probe's.
- A `404` or a `302` to login (not a strict auth denial).
- A witness recorded after the probe, or a denial page that echoes the canary or the id.
- A peer probe of the canonical path itself, or a collection-route probe.
- A peer that saw the id on a `2xx` page before the probe.

## Open items

- `assessPeerIsolation` still requires the peer's own JSON parent-collection baseline. An HTML peer baseline is never
  proven whole and fails closed, and a show-path probe whose concrete parent is the denied canonical page cannot supply
  one. Hits that only have HTML collections stay rejected until that floor is revisited (outside this lease).

Fixes: COHORT-B-N3-HTML-PEER-OWNER-EXCLUSIVE
