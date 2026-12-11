# BH45 bug hunt: `kovo.ws` run fact-log exchange identity per proof call (audit ID ledger)

- Date: 2026-12-10
- Scope: host-minted round exchange ids in `verify/coding-prove/prove-host-dispatch.ts` (`hostMintedExchangeId`) and
  duplicate-id handling in the confirmation-kernel `HostFactLog.recordExchange` (`src/server/host-fact-log.ts`). The
  kernel change only narrows, so it goes through the R3-05 lane.
- Framing: defensive verification-kernel QA. Each fact-log id names one observed exchange. A later exchange must
  never resolve to an earlier, unrelated fact (`0` FP on clean twins).

## Audit IDs

| ID                             | Surface                                                  | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------ | -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH45-WS-FACT-LOG-CALL-IDENTITY | `recordWebsocketExchange` / `HostFactLog.recordExchange` | WS ids were `${runId}:r${round}:ws${seq}`. One prove host and one run fact log serve every proof call, and `seq` restarts per round, so a second proof call's WS conversation reused the first call's id. `recordExchange` silently returned the earlier fact. The second conversation was then missing from the run log, and its id resolved to the first call's actor, frames and `seq`. A tenancy proof window (`proveOriginQuiesceWindow`) that held that WS mutation counted no foreign mutation, read the origin as quiesced, and let a cross-tenant readback that the sibling write explains go on to confirm. | Host-minted ids (WS conversations, WS anonymous controls, header-less HTTP fallback) are scoped by the round's run-unique session (`r1:7`, `explore:3`). `recordExchange` throws on an id collision whose wire content (method, origin, path, status, bodies, actor) differs. An identical re-record of the same exchange stays idempotent, so a benign duplicate never fails a run. Pins in `tests/prove-ws-fact-log-cross-call-identity.test.ts` all fail on the pre-fix tree: distinct per-call ids and actors, the content-collision throw with the idempotent clean twin, and the tenancy window that now rejects `foreign_mutations_in_window` (`null` pre-fix). |

## Notes

- Parity corpus cases feed kernel inputs directly, and the WS id mint is upstream of the kernel. The pre-fix lost
  update is therefore unit-pinned at the adapter boundary (prove host -> run fact log -> quiesce window).
- The other writers into a shared run log already mint run-unique ids: live egress uses store row ids and
  `ws:<uuid>`, and the Gate-6 and replay retests pair one fresh fact log with one send closure. The throw is
  defense in depth for any future id-scheme regression.
- The collision check compares with `Object.is`, so an identical re-record with a `NaN` status is idempotent too.

## Review

R3-05 independent fresh-session review (`claude-opus-5-5`): APPROVE, with no tightening required. The reviewer
authored the rejecting bypass variant `bh45-fp-tenancy-sibling-ws-conversation-in-window`. In it, a sibling worker's
WS conversation (`101`) inside a tenancy delete window explains the 404 readback. It rejects as
`tenancy_canary/intervening_mutation` and confirms if the sibling is a replay-safe read.

Residuals (out of scope, ticket separately):

- Live egress also mirrors each `kovo.ws` conversation as a `GET` fact (`engine/live-egress.ts`
  `recordV9WebSocketExchange`), which the quiesce window skips as a replay-safe read. Switching it to `WS` would
  double-count a round's own conversation as foreign, because the uuid id is not in the round's set.
- WS conversations open no `OriginDispatchLedger` dispatch, so an in-flight sibling WS is bounded only by the round
  quiesce barrier.
- Session uniqueness is per prove host. Gate-6 reuses one fact log across two hosts, but its transport always stamps
  `g6:x` ids and has no WS, so host-minted ids cannot reach it. A regression there would now throw instead of
  aliasing.
