/**
 * Phase-0 GraphQL-over-WS transport event ceilings (`discovery/providers/phase0/stages/origin-graphql-ws.ts`).
 *
 * `maxSampleFrames`: redacted received frames previewed in one `phase0.graphql_ws_transport` event;
 * `maxSampleFrameChars`: chars kept per previewed frame. Never silent: received frames past the sample are counted
 * in the event's `redactedFrameSampleOmitted`, and every previewed frame carries its own `clippedChars`.
 */
// kovo-cap: physical:PHASE0_GRAPHQL_WS_EVENT_BUDGETS (event preview size; omitted frames + clipped chars counted)
export const PHASE0_GRAPHQL_WS_EVENT_BUDGETS = Object.freeze({
  maxSampleFrames: 4,
  maxSampleFrameChars: 512,
} as const)

/**
 * Scan-runtime `kovo.ws` conversation ceilings (`app/kovo-scan-runtime-ws.ts`), mirroring the
 * `RequestBroker.probeWebsocket` one-shot defaults so both WS egress entry points share one envelope.
 * `maxFrames` bounds received frames per conversation (the wire log keeps `2 * maxFrames` sent + received);
 * `maxBytes` bounds total frame bytes; `defaultTimeoutMs` / `maxTimeoutMs` clamp the caller's deadline.
 * Never silent: a conversation that fills its frame log bumps `broker.ws_frame_budget_reached`.
 */
// kovo-cap: physical:RUNTIME_PROVE_WS_BUDGETS (per-conversation wire bounds; frame-budget hits counted)
export const RUNTIME_PROVE_WS_BUDGETS = Object.freeze({
  maxFrames: 10,
  maxBytes: 64 * 1024,
  defaultTimeoutMs: 10_000,
  maxTimeoutMs: 20_000,
} as const)
