# C54 K2b tenancy Location wiring: empty-body `201 Created` + `Location` in `tenancy_canary` (audit ID ledger)

- Date: 2026-12-11
- Stream: `c54-k2b-tenancy-loc` (Council `c54-oss-0day-oracles` Wave 2, Kernel M3), on top of `c54-k2a-loc-pred`.
- Scope: `src/server/kernel/oracles/tenancy-secondary-fk.ts` (behavioral), `tenancy-canary.ts` (no change needed).
- Framing: defensive verification-kernel QA. An empty-body `201` create that names its object only through `Location`
  must work across every `tenancy_canary` mode. Clean twins keep `0` FP.

## Change IDs

| ID                     | Kernel surface                                   | Change                                                                                                                                                                                                                                                                          | Pin                                                                                                          |
| ---------------------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| C54-K2B-SFK-LOC-PROBE  | `evaluateSecondaryFkWrite` probe success gate    | A `secondary_fk_write` probe that answers `201` with an empty / non-JSON body passes the success gate only when its `Location` names a fresh server-minted child (`extractServerMintedLocationId`). That is the commit signal only; the afterRead must still bind the attach.   | `tests/kernel-tenancy-location-201-kernel.test.ts`, parity case `c54-tenancy-location-201-slug-no-canary-fp` |
| C54-K2B-ANCHOR-LOC-PIN | `canaryCore` `anchorOk` / `createdObjectBinding` | No kernel edit. K2a already binds the Location id. `read` anchors on the create request carrying the canary, and `write` / `delete` anchor on the owner before-read holding the canary on the id-owning record. Regression tests pin all three modes plus the slug clean twins. | `tests/kernel-tenancy-location-201-kernel.test.ts`                                                           |

## Findings

- Canonicalized client slugs (`Location: /api/items/my-slug-2` from a client title) bind only when the probed record holds
  the victim canary on itself. A slug canonicalized from the canary itself fails the existing sliding-window reflection
  check (`canary_reflected_from_request`).
- `canaryCore` is pinned at 633 lines (`scripts/size-baseline.json`), so it stays unchanged.

## Follow-ups

- Seam edge `E5` (`kernel.tenancy.created_id_location_bound`): `TenancyCanaryEvidence` has no binding-source field and
  no reader. Adding one would be hollow wiring. It needs a host-side consumer stream first.
- Location-bound `write` / `delete` before-reads keyed `uid` (not `ID_KEY_RE`) lose the binding: `objectBoundCanary`
  (`tenancy-context-swap.ts`) owns ids via `hasOwnId`. JSON-body creates accept `uid`. The fix is outside this lease.
