/**
 * Turn-1 Action/World Briefing renderer (split from `app-knowledge-index.ts`): a deterministic, byte-stable render of
 * the frozen `ProtocolSurface` (sink hypotheses first, then role premises, Server Actions, tRPC, GraphQL, tenant
 * headers) that leads every swarm worker's kickoff. Bounded only by the caller's character budget (default: the
 * context-window ceiling `APP_KNOWLEDGE_BRIEFING_MAX_CHARS`); every dropped row is counted in `truncated`.
 *
 * Live Wire Contract & Captured Anomalies (`liveWireContractLanes`): budget lanes for the Persona World State page —
 * the detected tRPC transformer (`superjson` | `plain`, from the Plane-2 templates, else the run's Plane-1 captured tRPC
 * frames, through the shared slot codec) with its
 * exact GET / POST wire template, each persona's observed non-secret tenant headers, high-signal captured anomalies
 * pointing at `ctx.captured()` / `ctx.replay()` with their pre-recorded `hostExchangeId`s, and every working wire
 * template ranked by richness (the page allocator trims and counts the remainder).
 */
import { type ExploreProtocolFrame } from '../verify/rpc/explore-rpc-protocol.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

export type BriefingSection =
  | 'sink_hypotheses'
  | 'server_actions'
  | 'trpc_procedures'
  | 'graphql_operations'
  | 'tenant_headers'
  | 'role_premises'

export interface TurnOneBriefingStats {
  readonly chars: number
  /** Rows rendered per section. */
  readonly listed: Readonly<Record<BriefingSection, number>>
  /** Rows dropped per section by the character budget; the full list stays in `repo_search`. */
  readonly truncated: Readonly<Record<BriefingSection, number>>
  readonly charBudgetHit: boolean
}

const isTrpcExemplar = (ex: WireExemplar): boolean =>
  ex.redactedBodySkeleton?.kind === 'trpc' ||
  Boolean(ex.protocolHeaders.xTrpcSource) ||
  (ex.operationKey ?? '').includes('#trpc:')

/** Redacted wire exemplars as protocol-detection frames (body skeletons keep the envelope keys). */
export function wireExemplarProtocolFrames(
  exemplars: readonly WireExemplar[],
): ExploreProtocolFrame[] {
  return exemplars.map(ex => {
    const shape = ex.redactedBodySkeleton?.jsonShape
    const ct = ex.protocolHeaders.contentType
    return {
      method: ex.method,
      pathAndQuery: ex.path,
      ...(ct ? { headers: { 'content-type': ct } } : {}),
      body: shape === undefined ? null : JSON.stringify(shape),
      ...(isTrpcExemplar(ex) ? { transport: 'trpc' } : {}),
    }
  })
}
