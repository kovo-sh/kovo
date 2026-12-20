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
import type { SwarmModuleSignal, SwarmUnitTier, SwarmUnitTrack } from './swarm-unit-planning.ts'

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
  /** Contract-violation Blueprint units streamed by the white-box Code Auditor (deduped). */
  readonly blueprints: number
  readonly originsVisited: readonly string[]
  readonly truncated: Readonly<Partial<Record<SwarmTruncationKind, number>>>
}

export type { SwarmModuleSignal, SwarmUnitTier, SwarmUnitTrack }

export interface SwarmWorkUnit {
  readonly origin: string
  readonly module: string
  readonly claimKey: string
  /** Host-authored brief of a `hyp/*` / `proto/*` unit (route-module units use the generic hunt brief). */
  readonly brief?: string
  /** Route module of a `bp/*` unit's endpoint (binds the compiled sink dossier to the blueprint hunter). */
  readonly routeModule?: string
  /** Impact-first fair-share scheduling track (`interleaveImpactFirst`); untracked units ride `rest`. */
  readonly track?: SwarmUnitTrack
  /** Claim keys of the single-endpoint micro-units a coalesced unit also covers (`coalesceMicroUnits`). */
  readonly coalescedClaimKeys?: readonly string[]
  /** Scheduling pass: `2` = a Pass-2 retry (`mintPass2FrontierUnits`); omitted = Pass 1 (runs first on every lane). */
  readonly pass?: 1 | 2
}
