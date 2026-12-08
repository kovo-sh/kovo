import type { SwarmWorkUnit } from './swarm-blackboard.ts'
import { type ImpactTrack } from './swarm-impact-rank.ts'

/**
 * Structural priority tier of a work unit (lower runs first):
 *   0 `policy_lead`        — a white-box role-guard lead / guard asymmetry / host role premise binds into the module;
 *   1 `protocol_mutation`  — Server Actions, tRPC mutations, GraphQL mutations;
 *   2 `mutation`           — mutating REST routes;
 *   3 `read`               — GET-only / static surface.
 */
export type SwarmUnitTier = 0 | 1 | 2 | 3

/** Host-known priority signal for a module (derived from the AppKnowledgeIndex; never a model claim). */
export interface SwarmModuleSignal {
  /** Absent = applies to the module on every origin that has it. */
  readonly origin?: string
  /** Route template, `METHOD /path` route hint, or protocol op template (`/graphql#gql:mutation:x`). */
  readonly pathTemplate: string
  readonly tier: SwarmUnitTier
  /** Compact host-known label (hunter focus kickoff); never a raw body. */
  readonly label: string
  /** Source-declared op (white-box): mints a unit when no live module binds it (`mintStaticOpModules`). */
  readonly staticOp?: boolean
}

/** Mode D path-traversal / archive-slip proof recipe: only `ctx.prove.fileBoundary` stamps the lab FS sentinel. */
export const fileBoundaryProveRecipe = (): string =>
  'Mode D recipe (file_boundary / path_traversal): verify_finding({ script }) ONLY - omit scriptRunId and exchangeIds. ' +
  "await ctx.prove.fileBoundary({ mode: 'out_of_root_read', persona: '<non-owner>', baseline, control, variant: " +
  "{ path } }) with enough '../' segments before {{sentinelPath}} (or the absolute {{sentinelPath}}); writes / archive " +
  "extraction use mode 'out_of_root_write' | 'archive_slip' with {{sentinelDir}}/{{fileNonce}}. Never settle it " +
  'with a run_sandbox_script scriptRunId.'

/** Run-unique claim key of one origin/module work unit (re-exported by `swarm-blackboard.ts`). */
export const swarmClaimKey = (origin: string, module: string): string => `${origin}::${module}`

/** Prefix of the Tier-1 protocol cluster units (one per origin x transport). */
export const SWARM_PROTOCOL_UNIT_PREFIX = 'proto/'

/**
 * Weighted fair-share scheduling track of a planned unit. High-impact: `high_impact_sink` (crawled-space live-bound
 * white-box `hyp/*` sink hypotheses) and `blueprint` (other `hyp/*` sink hypotheses). CRUD sweeps: `autorize` (pre-swarm
 * Tier-0 dossiers), `policy-lead` (role-guard lead modules), `proto` (protocol clusters + protocol-mutation modules)
 * and `rest` (plain REST / read surface).
 */
export type SwarmUnitTrack = ImpactTrack

export const withTrack = (
  units: readonly SwarmWorkUnit[],
  track: SwarmUnitTrack,
): SwarmWorkUnit[] => units.map(u => ({ ...u, track }))

/**
 * Pre-swarm -> swarm unit stream, keyed by a run-shared host object (the run's host breaker): the pre-swarm Autorize
 * stage publishes unconfirmed Tier-0 units as they settle; the run's `SwarmCoordinator` subscribes (buffered units flush
 * on subscribe). Absent subscriber = clean fallback: units buffer and the frozen dossier handoff plans them as before.
 */
type PreSwarmUnitSink = (units: readonly SwarmWorkUnit[]) => void
const preSwarmUnitStreams = new WeakMap<
  object,
  { readonly buffered: SwarmWorkUnit[]; sink: PreSwarmUnitSink | null }
>()

export function publishPreSwarmUnits(
  runKey: object,
  units: readonly SwarmWorkUnit[],
): 'streamed' | 'buffered' {
  const stream = preSwarmUnitStreams.get(runKey) ?? { buffered: [], sink: null }
  preSwarmUnitStreams.set(runKey, stream)
  if (stream.sink) {
    stream.sink(units)
    return 'streamed'
  }
  stream.buffered.push(...units)
  return 'buffered'
}

export function subscribePreSwarmUnits(runKey: object, sink: PreSwarmUnitSink): () => void {
  const stream = preSwarmUnitStreams.get(runKey) ?? { buffered: [], sink: null }
  preSwarmUnitStreams.set(runKey, stream)
  stream.sink = sink
  if (stream.buffered.length > 0) sink(stream.buffered.splice(0))
  return () => {
    if (stream.sink === sink) stream.sink = null
  }
}
