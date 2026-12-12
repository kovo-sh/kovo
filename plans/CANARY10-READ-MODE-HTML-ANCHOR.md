# CANARY10-READ-MODE-HTML-ANCHOR: read-mode HTML owner-page anchor for server-rendered created objects

- Date: 2026-12-12
- Stream: `fix-canary10-read-mode-html-anchor` (kernel lane, R3-05 review required).
- Scope: `src/server/kernel/oracles/tenancy-created-id.ts` (wiring only, net `-9` lines, now 791/800) plus the new sibling
  `src/server/kernel/oracles/tenancy-created-id-html-read.ts` (pure, sync, EvidenceView-firewall clean). The sibling
  holds the anchor predicate and the pure PRG path / query helpers moved out of the created-id file (`isStaticTail`,
  `isIdSegment`, `queryParams`, `carriesIdToken`, byte-identical bodies). `scripts/kernel-manifest.json` is regenerated
  (`gen-kernel-manifest.ts --write`).
- Framing: defensive verification-kernel QA (`tenancy_canary` `read`, cross-tenant only). Clean twins keep `0` FP.

## Problem (10-app OSS canary, `task-7707` Gate-2 autopsy)

Server-rendered apps (Django / Rails form creates) answer the victim create with HTML, or with a redirect that names no
object id (`302 Location: /dashboard/`). The victim's object id only appears later, in the owner's own show page
(`/submissions/42/`). `read` mode had no binding for that shape. `htmlSeedPathBinding` (J-N2) runs only in write / delete,
and the PRG bindings need a redirect id or a collection `Location`. So a cross-tenant read of the owner page that leaked
the canary still rejected with `victim_object_binding_missing` (`janeway` 18 GT, `human-essentials` 12 GT).

## Change

| ID                             | Surface                                                                           | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Pin                                                                                               |
| ------------------------------ | --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| CANARY10-READ-MODE-HTML-ANCHOR | `nonEchoingCreatedBinding` (read, non-peer) -> `htmlAnchorReadId` (sibling), last | This binding runs only after the PRG and owner-readback bindings both miss, and only for non-peer claims (C62: an owner page may be a team-visible view). It binds when every condition holds at once. (a) The mint is an authenticated `POST` / `PUT` / `PATCH` non-read whose request carries the canary, answered `2xx` or a same-origin PRG bounce (`exchangeIsPostRedirectGet`, never a login sink), with no typed denial. (b) Owner pages are taken only from the owner's credential lineage after the mint (`lineageAfter`), never its first exchange (a flash replay), and host-ordered before the probe (`precedes`). Each is a substantive `2xx` non-JSON read on the create's origin that echoes the canary, whose request never carries it, with a fragment / escape free path. Every such page with templated segments (other than the owner's `tenant_ref`) must share ONE key: a single id-shaped, non-public segment. Two show pages echoing the canary (a sidebar) or a two-id path name no one object. The probe reads one of those pages itself: its `tenant_ref`-equivalent path with the id at the same index, bound to that page's decoded operation (`bindEvidence` / `operationRequirement`). A sub-view the owner never read is another operation and never binds. (c) The id is fresh: the create request never names it, and no exchange recorded at or before the create names it in a URL target or as a URL path segment (`idSeenBefore`). No mutation's `Location` names it unless that mutation's own request does. This covers the create's own redirect: a redirect-declared id belongs to the PRG bindings, which judged it first, so this anchor never rescues their clean twins (cross-origin / fragment / multi-valued `Location`, re-issued containers). (d) No principal other than the owner ever sent the canary. No named non-owner principal mentioned the id before the probe (`foreignSighting`). No anonymous exchange was served a `2xx` on the probe path or an anchor path, or a `2xx` naming the id. (e) The probe is a non-JSON read on the create's origin with an unambiguous, escape-free target. Every later `tenancy_canary` gate still runs on the bound id. | `tests/kernel-created-id-read-mode-html-anchor.test.ts`, `r305-created-id-html-read-anon-page-fp` |

Write / delete are unchanged (`htmlSeedPathBinding` / `prgHtmlWriteBinding`). Peers stay closed (the PRG peer path with
an owner-exclusive denial witness is the only peer HTML binding). The read binding's `holds` is constant `false`, so it
never credits a write after-read.

## Clean twins (all stay rejected)

- No owner readback of the show page, or a readback without the canary: `victim_object_binding_missing`.
- An anonymous `2xx` of the probed page, with or without the canary (the parity pin): `victim_object_binding_missing`.
- An anonymous `2xx` page naming the id, or a prober page naming the id before the probe.
- An unrelated path id (`/submissions/43/`), another collection (`/reviews/42/`), or a sub-view the owner never read
  (`/submissions/42/edit/`).
- A clean twin answering `403` (`probe_not_ok_or_empty_data`) or a canary-free page (`canary_absent_from_probe_data`).
- An id that existed before the create: named in the create's path or form, or linked by an earlier page.
- A canary the prober itself sent.
- A readback that is the owner's first exchange after the create (flash replay), or one on another credential lineage.
- An owner path with two templated ids (`/groups/9/submissions/42/`), or two owner show pages echoing the canary: ambiguous.
- A create redirect that names the id (any shape), or another mutation redirected to the id without naming it.
- A same-tenant peer probe.

Mutation check: dropping any one guard (uniqueness, operation binding, mint-request mention, earlier sighting, `Location` re-issue, foreign
sighting, anonymous `2xx`, flash replay) flips at least one clean twin to `confirmed`. The existing PRG / created-id
suites (294 tests, including the PRG clean twins this anchor first re-bound during development) stay green.

## Parity pin

`tests/parity/corpus/r305-created-id-html-read-anon-page-fp.json` pins
`tenancy_canary/victim_object_binding_missing`. It is registered in `TENANCY_PINS` (`tests/kernel-parity-pin.test.ts`,
4 lines; the harness pins tenancy cases only through that table). Replacing its anonymous `200` with a login `302`
confirms, so the pin isolates the anonymous-publicness veto.
