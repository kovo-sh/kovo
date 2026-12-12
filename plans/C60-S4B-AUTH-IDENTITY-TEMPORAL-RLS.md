# C60 S4b: auth / identity / temporal / field-scope host-order and raw-wire binding

Fixes: `C60-S4B-AUTH-IDENTITY-TEMPORAL-RLS`. Parent: `C60-TYPED-KERNEL-EVIDENCE-VIEW` (S1a seal, S3a `bind()`).

## Scope landed

This slice lands the held P1 acceptance bugs of this oracle family. The `EvidenceView` migration itself does not
land here (see "Blocked"). Each fix uses the host-order / raw-wire primitive the view will own (`precedes`,
`repeatsJsonKey`, `sameEntryOperation`), so the later view migration is a mechanical swap.

| ID        | Site                                                           | Failure                                                                                                                                                                                                                                                 | Fix                                                                                                                                                                                                                                                                                                                                                                |
| --------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| C60-S4B-1 | `temporal-revocation.ts` `evaluateTemporalRevocation`          | The anonymous control had no host placement. A control in flight across the revocation (or unordered against stamped arms) may have observed either side of it, yet it decided which leaves were victim-private.                                        | The control must be strictly before or after each of the baseline, the revocation and the replay in host event order. A straddling or unplaced control rejects `anon_control_invalid` (flash-suppliable, never refuted).                                                                                                                                           |
| C60-S4B-2 | `field-scope-rls.ts` `requestCanaryCount`                      | The mint slot count read the last-wins `JSON.parse` fold. A raw body that repeats a key hid a second canary slot from the count.                                                                                                                        | A raw request body that repeats a JSON key is unobserved (`null`), so `canary_mint_ambiguous_field`.                                                                                                                                                                                                                                                               |
| C60-S4B-3 | `field-scope-rls.ts` `evaluateFieldScopeRls` (cited responses) | A privileged or bypass response that repeats a key (e.g. two `id`s on one member) was attributed to the victim object by the last-wins fold.                                                                                                            | Either cited response repeating a JSON key rejects `object_type_ambiguous`. Corpus pin `r305-c60-s4b-duplicate-key-witness-object-fp`. A mask that repeats a key is `not_policy`.                                                                                                                                                                                  |
| C60-S4B-4 | `field-scope-rls.ts` mint / mask bracket                       | Mint ordering and the mask bracket compared completion `seq` only. A mask sent before the mint completed (reading the pre-mint state), or one in flight across the bypass, bracketed it.                                                                | Observations must follow the mint in host order (`order_before_mint`). The veto set (tenant + policy classification) is every mask that may lie after the mint. Each bracket side keeps only masks host-placed strictly before / after the bypass. An empty host side is missing evidence (deferred `witness_session_unobserved`, never hides a later refutation). |
| C60-S4B-5 | `stale-privilege-guard.ts` `sameOperation`                     | `protocolOperationsAgree` treated two codec sentinels (`gql:truncated`, `gql:persisted:invalid`, overflow tails) or two repeated-key bodies as the same operation. An unrelated opaque denied control could then credit as the terminal's clean denial. | Credit-side `sameOperation` also requires `sameEntryOperation` (observed, non-sentinel, no repeated key). Rule A still collects denied controls with the veto-side `mayShareOperation`, so a defective opaque control keeps vetoing. A pre-chain control that names no observed operation never credits (`operation_unobserved`).                                  |

No new reject codes: every rejection reuses a registered code (`reject-codes/{temporal-revocation,tenancy}.ts`).
Unstamped transcripts keep the seq fallback of `precedes`, so no existing TP flips.

## Blocked (needs an out-of-lease slice)

The 5 files cannot leave `scripts/evidence-view-pending.json` in this lease:

- No production oracle seals a view yet. Seal inputs (`seq`, stamps, `WireBody`, request) must be built from
  `WitnessedWireExchange` / `FactExchange` / `HydratableEntry`. That adapter reads raw custody fields, so it belongs
  in `evidence-view/seal.ts` (or a sibling view file), not in a migrated oracle.
- The view exposes no request-side decode (`decodedOperation`, request JSON) or payload walk over request bodies.
  `identity-binding` / `auth-state-machine` / `field-scope-rls` read these today.
- Live custody makes unstamped arms `unordered`. The legacy corpus is unstamped, and only the test-only
  `sealOfflineSnapshotForTests` keeps the seq fallback. A live-sealed migration would flip every unstamped TP.

Follow-up: an S4b-wiring slice leased on `evidence-view/{seal,types}.ts` that adds the witnessed / fact-graph adapters
and request accessors, then migrates these 5 files and prunes them from the pending list.

## Verification

- `tests/kernel-c60-s4b-evidence-view.test.ts`: 8 FP cases (each confirms on the base) plus 3 clean twins
  (unstamped and stamped field-scope, a temporal control before the baseline / after the replay, an observed
  GraphQL operation in the guard).
- Corpus pin `r305-c60-s4b-duplicate-key-witness-object-fp` (`field_scope_rls/object_type_ambiguous`). It confirms on
  the base. Clean twin: `v11-k2a-field-scope-nested-alias-tp`.
