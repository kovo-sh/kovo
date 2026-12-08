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
