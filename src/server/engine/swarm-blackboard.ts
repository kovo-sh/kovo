/**
 * C17 Flash Swarm shared blackboard (Move 4, seam C17-E10 / C17-E12).
 *
 * One run-scoped, in-memory board that every swarm worker (World & Auth Scout, Hunter-Verifiers,
 * Sibling-Sweep workers) and the background `$0`-LLM matrix sweep read and write concurrently:
 *
 *   - host-attested app tenant IDs (never model claims: callers pass IDs the host attested on the wire);
 *   - discovered entity-creation wire recipes (so one worker's setup knowledge is reusable by all);
 *   - route / module work claims with lease expiry (no duplicate effort; per-origin coverage accounting);
 *   - kernel-confirmed findings + failed-attempt antipattern summaries (negative knowledge);
 *   - passive structured observations ingested from the request broker, the matrix sweep, and live REPL scripts.
 *
 * Lock-free by construction: every mutation is a synchronous check-and-set on the single JS event loop
 * (no `await` inside a critical section), so two workers racing for one claim resolve deterministically.
 * Every collection is bounded; drops are counted in `snapshot().truncated` and announced once per kind
 * through a `truncated` event (never silent). Listener failures are isolated and reported once.
 */
import { structuralPriorityTier } from '../discovery/audit/sink-hypothesis-slices.ts'
import type { RouteMatchTier } from '../discovery/audit/sink-template-compile.ts'
import { MAX_SINK_CALL_DEPTH } from '../run-safety-budgets.ts'
import {
  SWARM_PROTOCOL_UNIT_PREFIX,
  swarmClaimKey,
  type SwarmModuleSignal,
  type SwarmUnitTier,
  type SwarmUnitTrack,
} from './swarm-unit-planning.ts'

/** Confirmation is decided by the kernel; the board only records and fans out kernel verdicts. */
export interface SwarmConfirmedFinding {
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly oracle: string
  readonly summary: string
  readonly workerId: string
}

export type SwarmTruncationKind =
  | 'recipes'
  | 'findings'
  | 'antipatterns'
  | 'observations'
  | 'tenants'
  | 'blueprints'
  | 'auditedFiles'

export interface SwarmBlackboardSnapshot {
  readonly tenantIds: readonly string[]
  readonly recipes: number
  readonly activeClaims: number
  readonly confirmedFindings: number
  readonly antipatterns: number
  readonly observations: number
  /** Exploit Blueprint units streamed by the white-box Code Auditor (deduped). */
  readonly blueprints: number
  readonly originsVisited: readonly string[]
  readonly truncated: Readonly<Partial<Record<SwarmTruncationKind, number>>>
}

export { SWARM_PROTOCOL_UNIT_PREFIX, swarmClaimKey }
export type { SwarmModuleSignal, SwarmUnitTier, SwarmUnitTrack }

export interface SwarmWorkUnit {
  readonly origin: string
  readonly module: string
  readonly claimKey: string
  /** Host-authored brief of a `hyp/*` / `proto/*` unit (route-module units use the generic hunt brief). */
  readonly brief?: string
  /** Route module of a `bp/*` unit's endpoint (binds the compiled sink dossier to the blueprint hunter). */
  readonly routeModule?: string
  /** Max `structuralPriorityTier` (0..17) of the hypotheses a `hyp/*` unit binds (fair `bp/*` admission). */
  readonly structuralPriorityTier?: number
  /** Impact-first fair-share scheduling track (`interleaveImpactFirst`); untracked units ride `rest`. */
  readonly track?: SwarmUnitTrack
  /** Claim keys of the single-endpoint micro-units a coalesced unit also covers (`coalesceMicroUnits`). */
  readonly coalescedClaimKeys?: readonly string[]
  /** Scheduling pass: `2` = a Pass-2 retry (`mintPass2FrontierUnits`); omitted = Pass 1 (runs first on every lane). */
  readonly pass?: 1 | 2
}

/** Prefix of the streaming Code Auditor's Exploit Blueprint units (claimed ahead of every planned unit). */
export const SWARM_BLUEPRINT_UNIT_PREFIX = 'bp/'

/** Prefix of the Tier-0 white-box sink-hypothesis units (one per sink family x route cluster). */
export const SWARM_HYPOTHESIS_UNIT_PREFIX = 'hyp/'

/** Structural view of a compiled sink hypothesis (`CompiledSinkHypothesis`; kernel lead, never a finding). */
export interface SwarmSinkHypothesisRef {
  readonly id: string
  readonly family: string
  readonly kind: string
  readonly operationKey: string
  readonly entrypointKind: string
  readonly hops: number
  readonly unboundParams: readonly string[]
  readonly requestShapeHint?: string
  readonly routeMatchTier?: RouteMatchTier
}

/**
 * Structural risk score of a sink hypothesis (higher first): the shared 18-band `structuralPriorityTier` (route
 * evidence tier x concrete `k=v` dispatch guard x multi-action alternates; the same primitive ranks code slices), then
 * the base score (unchecked caller-controlled names weigh double, fewer call hops rank higher) squashed into `[0, 1)`
 * so no unbound count can cross a band. No vocabulary.
 */
export function sinkHypothesisRisk(
  h: Pick<
    SwarmSinkHypothesisRef,
    'hops' | 'unboundParams' | 'operationKey' | 'requestShapeHint' | 'routeMatchTier'
  >,
): number {
  const base = h.unboundParams.length * 2 + Math.max(0, MAX_SINK_CALL_DEPTH - h.hops)
  return structuralPriorityTier(h) + Math.floor((base / (base + 1)) * 1000) / 1000
}

export const isHypothesisUnitModule = (module: string): boolean =>
  module.startsWith(SWARM_HYPOTHESIS_UNIT_PREFIX)
