# C54 K2a Location predicate: server-minted created-object id from `Location` (audit ID ledger)

- Date: 2026-12-11
- Stream: `c54-k2a-loc-pred` (Council `c54-oss-0day-oracles` Wave 1, Kernel M3)
- Scope: `src/server/kernel/support/typed-outcome.ts`, `src/server/kernel/oracles/tenancy-location-id.ts`,
  `src/server/kernel/oracles/tenancy-created-id.ts`.
- Framing: defensive verification-kernel QA. A non-JSON create that names its object only through `Location` binds
  that object for `tenancy_canary`. A client-chosen or already-existing id must fail closed (`0` FP on clean twins).

## Change IDs

| ID                    | Kernel surface                  | Change                                                                                                                                                                                                                                                | Pin                                                                                                   |
| --------------------- | ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| C54-K2A-LOC-PREDICATE | `exchangeNamesCreatedLocation`  | `201` (envelope `ok`) or `302` / `303` with exactly one comma-free, non-auth-sink `Location`, resolved per RFC 3986 against the effective request URI onto the exchange's own http(s) origin. `exchangeIsPostRedirectGet` is unchanged.               | `tests/kernel-tenancy-location-id.test.ts`                                                            |
| C54-K2A-LOC-CUSTODY   | `extractServerMintedLocationId` | Binds only the exact single child segment below the request path (no query, fragment, percent-escapes or slug normalization). Vetoes ids reflected raw or URL-decoded by any create request plane, and ids seen in any plane at or before the create. | `tests/kernel-tenancy-location-id.test.ts`, parity case `c54-tenancy-location-id-client-slug-echo-fp` |
| C54-K2A-LOC-WIRE      | `createdObjectIdForProbe`       | Empty / non-JSON, non-canary-echoing create bodies fall back to the Location id; JSON bodies stay on root-key extraction; callers pass the graph transcript for custody.                                                                              | `tests/kernel-tenancy-location-id.test.ts`, parity case `c54-tenancy-location-id-client-slug-echo-fp` |

## R3-05 review round 1 (claude-opus-5-5)

- Blocking: a fresh static view segment (`303`, `Location: /api/posts/recent`) passed every Location veto and confirmed.
  Read mode now also requires the probe's root record to hold the Location id beside the canary (`createdRecordHolds`),
  and `createdParentSubresourceId` rejects Location-named ids. Pin: `c54-tenancy-location-id-static-alias-route-fp`.
- Hardening: case-insensitive reflection/custody matching; ASCII JSON `\u00XX` and HTML numeric escapes decoded;
  opaque binary request bodies count as a mention; `Location` with whitespace, control characters or backslashes is
  rejected. Custody pin: `c54-tenancy-location-id-prior-sighting-fp`.

## R3-05 review round 2 (claude-opus-5-5)

- Blocking (same class): a view labeled with the Location segment (`{id: "trending", posts: [<canary record>]}`) held
  the root id while the canary sat on a listed record. The read-mode tie now also requires `objectBoundCanary` (the
  canary on the record that owns the id, never in an array element or embedded foreign-id record). Pin:
  `c54-tenancy-location-id-self-labeled-feed-fp`.

## R3-05 review round 3 (claude-opus-5-5)

- Blocking (same class, write mode): the Location-bound `holds` used for the after-read was subtree-only, so an
  attacker record appended to a global feed carried the mutation canary. Class flush: `objectBoundCanary` now lives
  inside the Location binding's `holds`, bounding the read probe, write/delete before-read and write after-read alike.
  Pin: `c54-tenancy-location-id-write-feed-foreign-mutation-fp`.
- Custody: an opaque binary earlier response body counts as a sighting (fail closed), matching the request plane.

## Follow-ups

- First-appearance custody sees only the exchanges in the oracle's fact graph (one prove round). Objects sighted in
  earlier rounds, discovery, or seed fixtures are not in scope; read mode is still tied to the probed record.

- The fact builder lowercases response header names last-wins, so a duplicated `Location` with two casings reaches facts
  as one value. Recorders that fold duplicates with `, ` are rejected by the comma veto. A `headerTruncated` /
  `locationCount` producer does not exist yet.
- `tenancy-canary.ts` anchor gates and `tenancy-secondary-fk.ts` Location wiring belong to `c54-k2b-tenancy-loc`.
