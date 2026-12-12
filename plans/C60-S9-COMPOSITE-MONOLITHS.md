# C60 S9: composite monoliths onto EvidenceView

Fixes: `C60-S9-COMPOSITE-MONOLITHS`. Parent: `C60-TYPED-KERNEL-EVIDENCE-VIEW` (S1d adapters `C60-S1D-EVIDENCE-VIEW-ADAPTERS`,
S8a seal boundary `C60-S8A-HOST-FACT-SEAL-BOUNDARY`). Wave 2 priority hotspot: `src/server/composite-terminal.ts` and
`src/server/composite-receipt.ts`.

## Landed

| ID       | Change                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C60-S9-1 | `composite-terminal.ts` leaves `scripts/evidence-view-pending.json` (0 firewall findings). `isStrictlyAfter` (raw `seq` + wall-clock comparator) is deleted; host order is `hostAfterIn(sealTranscriptView(entries))`, one legacy host-window view sealed by the S1d `hydratable_entries` adapter. Its `kernel-seq-window-baseline.json` residual is pruned.                                                                |
| C60-S9-2 | Raw request-body reads in the role-mint audit (`observedReadKey` bodyless read, `requestCarries`) go through the view's `rawBodyText` (`''` = sent with no body, `null` = the view cannot show it: a pre-parsed-only body or an exchange outside the view never reads as empty). `isReadEx` passes the step to `stepReadsState` instead of rebuilding it from raw fields.                                                   |
| C60-S9-3 | Object binding (held P1 `bh-proof-0e9146e52-6`): `matchesBoundTerminalControl` bound the operation but never the envelope-addressed object, so on a shared GraphQL / tRPC / JSON-RPC endpoint a denied control on ANOTHER id bound as the terminal's control (through `evidence-binding.ts`'s `object` dimension too). `sameEnvelopeObject` now requires `protocolControlArgsMatch`.                                        |
| C60-S9-4 | Replay target binding (held P1 `bh-proof-0e9146e52-7`): `isBoundModeAReplay` accepted a Mode-A replay of the same operation on another object (another GraphQL / RPC id, or another REST body object: `POST /redeem {code}`). A replay re-sends the probe's own request, so `sameReplayTarget` requires `sameEnvelopeObject` plus identical body arguments on every transport; the replay is ordered through `hostAfterIn`. |
| C60-S9-5 | Host-order window (promoted `composite-receipt.ts:2822`, `selectTerminalControl`): a terminal-hop control was credited with no host-order check, so an arm sent before an upstream chain exchange completed (it straddles the chain: a half-applied upstream state, e.g. a derived-crypto mint not yet landed) stood in as the clean denied control. `straddlesUpstreamWindow` rejects it.                                  |

### Order semantics (`hostAfterIn`)

- Two exchanges the view admits compare only through `view.order()`; a host wall clock that contradicts that order never
  credits (the old comparator's wall-clock conjunct, kept so nothing loosens).
- A pair the view cannot admit (no `seq`, no recorded `pathAndQuery`, no response status: `exchange_unsealable` /
  `envelope_absent`) keeps the untimed-transcript rule: strictly later host wall clock, else never "after".
- The straddle veto fires only on a provable wrong-side placement (an upstream exchange `after` the control). Declared
  pre-chain controls and ablation replays run their own state and are exempt: pre-chain controls are routinely recorded
  after a read-only upstream mint, and an ablation replay runs an ablated state by construction.

## Blocked (follow-up stream)

`composite-receipt.ts` stays in `scripts/evidence-view-pending.json` with 4 `raw-exchange-field` findings, all in
`collectRequestLeaves` (`requestJson` / `requestBody`). No lease-safe primitive reproduces its leaf plane:

- the view never exposes a pre-parsed-only body (`pre_parsed_lossy`), and most fixtures carry only `requestJson`, so a
  view-only plane drops value-binding TPs (and loosens the echo-exclusion veto);
- `stepRequestBody` and the codec (`decodeEntryRequest().args`) both decode a string `requestJson` (GraphQL-over-WS frame
  text), which the legacy plane kept as one opaque leaf. That binds five WS FP pins one stage later (`edge_binding` ->
  `attacker_provenance`; all still reject) and needs reviewed `tests/parity/pin-signatures/` edits outside this lease:
  `c53-k5-graphql-ws-fp`, `c53-k5-review-graphql-ws-foreign-id-frame-fp`, `r305-bh31-ws-decoy-frame-type-opkey-alias-fp`,
  `r305-bh31-ws-graphql-distinct-subscription-fp`, `r305-c51-ws-compound-frame-type-dead-session-control-fp`.

Follow-up: lease those five pin signatures, route `collectRequestLeaves` through `stepRequestBody` (one recorded-body
primitive), re-pin the five FP stages under R3-05 review, then prune `composite-receipt.ts` with `--write-pending`.

## Guards

- `tests/kernel-c60-s9-composite-evidence-view.test.ts` (< 1s): `hostAfterIn` order (sealed and untimed), envelope-object
  control and Mode-A replay-target mismatches reject, straddling terminal-hop controls reject on a derived-crypto chain
  (sealed view and untimed transcript), every clean twin stays confirmed. Each FP case is accepted on `main`.
- `tests/parity/corpus/r305-c60-s9-composite-control-straddle-and-target-fp.json` + pin signature
  (`terminal_impact/terminal_impact_unproven`): the derived-crypto straddle; reordering the control after the mint
  confirms.
