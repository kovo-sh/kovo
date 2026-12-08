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
 * Scan-runtime `kovo.ws` conversation envelope (`app/kovo-scan-runtime-ws.ts`), passed to
 * `RequestBroker.probeWebsocket` (which clamps it again to its own hard limits).
 * `maxFrames` bounds received frames per conversation; `maxBytes` bounds total frame bytes;
 * `defaultTimeoutMs` / `maxTimeoutMs` clamp the caller's wire deadline; `admissionGraceMs` is the extra
 * caller-signal headroom for broker admission (rate-limit lease) before the wire clock starts.
 * Never silent: a conversation that reaches `maxFrames` received frames (or GraphQL-over-WS
 * `frame_budget_exhausted`) bumps `broker.ws_frame_budget_reached`; reaching `maxBytes` (or
 * `byte_budget_exhausted`) bumps `broker.ws_byte_budget_reached`.
 */
// kovo-cap: physical:RUNTIME_PROVE_WS_BUDGETS (per-conversation wire bounds; frame + byte budget hits counted)
export const RUNTIME_PROVE_WS_BUDGETS = Object.freeze({
  maxFrames: 10,
  maxBytes: 64 * 1024,
  defaultTimeoutMs: 10_000,
  maxTimeoutMs: 20_000,
  admissionGraceMs: 2_000,
} as const)
