# TENANCY-HTML-PRG-CREATED-ID: bind non-reflected HTML PRG created ids on the owner's credential lineage

- Date: 2026-12-11
- Stream: `fix-tenancy-html-prg-created-id` (kernel lane, `--allow-kernel --kernel-review`).
- Scope: `src/server/kernel/oracles/tenancy-location-id.ts`, `src/server/kernel/oracles/tenancy-created-id.ts`
  (behavioral), `src/server/verify/coding-prove/prove-redirect-create.ts` (host custody pairing).
- Framing: defensive verification-kernel QA. A server-rendered form create
  (`POST -> 302 Location: /edit/4/?language=en`, then the owner's HTML readback) must bind its server-minted object id
  for `tenancy_canary` `read`. Clean twins keep `0` FP.

## Problem

`createdObjectIdForProbe` only took ids from JSON root keys. Its `Location` fallback (`extractServerMintedLocationId`) only
took a query-free single child segment directly below the request path. That fallback also used substring custody, so a
short numeric id like `4` always counted as "reflected", because the hex victim canary in the form body contains it. And the
`Location` holder required a JSON record owning the id. So Django- or Rails-style PRG creates with HTML readbacks always
ended at `victim_object_binding_missing`.

## Change IDs

| ID                    | Kernel / host surface                                 | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Pin                                                                                        |
| --------------------- | ----------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| HTML-PRG-LOC-ID       | `extractPrgRedirectId` (`tenancy-location-id.ts`)     | REST `POST` answered `302` / `303` folding `ok`, single same-origin non-auth-sink `Location` (`exchangeNamesCreatedLocation`), no fragment / `%` / empty segment, exactly ONE digit-bearing segment with digit-free static words around it (query allowed). Whole-token (`boundedContains`) request non-reflection and first-appearance custody over every earlier exchange. The shared substring custody of `extractServerMintedLocationId` is unchanged.                                                                                                                                         | `tests/kernel-tenancy-html-prg-created-id.test.ts`                                         |
| HTML-PRG-READBACK     | `createdObjectBinding` read -> `prgHtmlCreatedId`     | Fallback only when the record-owned binding does not bind. Requirements: non-JSON create with the canary in its request and not its response; a later owner exchange on the create's credential lineage (broker fingerprint unchanged or changed right after a `Set-Cookie`; missing fingerprint stops the walk) that is NOT the first after the redirect, is a substantive 2xx read of the exact `Location` segments, non-JSON, echoes the canary and does not carry it; no other persona sent the canary first; a non-JSON probe at the `Location` prefix + id with only static suffix segments. | `tests/kernel-tenancy-html-prg-created-id.test.ts`, `r305-tenancy-html-prg-existing-id-fp` |
| HTML-PRG-HOST-CUSTODY | `redirectCreatedSetupOf` (`prove-redirect-create.ts`) | A PRG setup whose `Location` the broker attested duplicated (`locationCount > 1`), truncated (`headerTruncated`), or ceiling-clipped never binds the victim mint. The kernel cannot see a repeated `Location` that Node's parser folded. `custodiedCreatedLocation` shares the same `locationCustodyBroken` check, and the echo-gap diagnostic names it.                                                                                                                                                                                                                                           | `tests/kernel-tenancy-html-prg-created-id.test.ts` (host suite)                            |

## Clean twins (all reject)

Failed-create flash (only the first follow-up echoes the canary); existing-object redirect (the id was linked earlier);
client-reflected id (raw / `%`-escaped in the create form); cross-origin / fragment / comma-joined / duplicate-key
`Location`; two digit-bearing segments; a readback that breaks the lineage, comes from another persona, reads another
path, reflects the canary, or is JSON; a probe at a foreign prefix or a non-static suffix; broker-attested duplicated /
truncated / clipped `Location` on the host.

## Findings / follow-ups

- Two-round prove on apps that re-issue `Set-Cookie` on every response: round 1 now confirms. Round 2 can still hit
  `intervening_share_or_grant`, because `victimIssuedHandle` (`tenancy-canary.ts`) counts round 1's cookie-setting probe
  as a run-wide redeemer hop carrying the round-1 id. That is pre-existing, conservative, and outside this lease.
  `tests/prove-redirect-create-cookie-rotation.test.ts` now accepts that deeper rejection.
- `write` / `delete` over HTML PRG creates stay unbound: there is no structural record to tie the before-read to.
- Parity harness: `TenancyPin.fingerprints` (per-exchange broker fingerprints) feeds the lineage walk for the FP pin.
