/**
 * The public type surface of the run-shared route ledger (`SwarmRouteLedger`, `swarm-route-ledger.ts`): sightings,
 * persona roster facts, wire anomalies, fold inputs / deltas and the raw route-coverage queries.
 */
import type { ExploreAutoMatrixRow } from '../../core/ports/explore-auto-matrix.ts'
import type { ExplorePriorRow, ExploreScriptExchange } from '../../core/ports/kovo-scan-runtime.ts'
import type { RouteUniverse } from './swarm-hop-tap.ts'

/**
 * How the run learned of a discovered operation: the repo's declared spec, a spec document served live, a browser frame,
 * or a worker's reading of the source (precedence order, `route-provenance.ts`).
 */
export type DiscoveredRouteOrigin =
  | 'declared_spec'
  | 'served_spec'
  | 'wire_index'
  | 'source_attested'

/** One route named by its method and path template (a declared-spec row or a source-read route). */
export interface NamedRoute {
  readonly method: string
  readonly pathTemplate: string
}

/** One first-seen `(persona, status, redirect target)` sighting of a route: who sent it and which worker round showed it. */
export interface RouteSighting {
  readonly persona: string
  readonly status: number
  /** The scrubbed route a `3xx` answer pointed at (`null`: no redirect, or no `Location`). */
  readonly locationTemplate: string | null
  readonly workerId: string
  readonly roundId: string
  /** The host fact-log exchange id of the first such sighting (`''`: unbound, never folded into a wire lead). */
  readonly exchangeId: string
  /** Host-attested: the persona is an `authenticated` roster persona (`false`: anonymous or not on the roster). */
  readonly authenticated: boolean
}

/** The attested persona roster facts a sighting's `authenticated` tag reads (a subset of `SwarmFloorPersona`). */
export interface LedgerPersona {
  readonly id: string
  readonly authenticated: boolean
}

/** One route the wire answered `2xx` / `3xx`. */
export interface LiveRoute {
  readonly op: string
  /** Its distinct `2xx` / `3xx` statuses, first-seen order. */
  readonly statuses: readonly number[]
  /** The first concrete path that answered `2xx` (`null`: none recorded, or a host-owned value was scrubbed from it). */
  readonly liveExemplar: string | null
}

/** One operation a round sent and each distinct answer it drew, first-seen order. */
export interface SentRoute {
  readonly op: string
  readonly sightings: readonly Pick<RouteSighting, 'persona' | 'status' | 'locationTemplate'>[]
}

/** One discovered operation, spelled as its strongest origin spells it. */
export interface DiscoveredRoute {
  readonly op: string
  readonly origin: DiscoveredRouteOrigin
}

/** Raw counts of the run's route ledger (the footer's `route_ledger=<discovered>d/<wire_sent>s` and `verbs_sent`). */
export interface RouteLedgerTally {
  /** Distinct operations any `DiscoveredRouteOrigin` named. */
  readonly discovered: number
  /** Distinct operations a brokered hop or folded explore round sent. */
  readonly wireSent: number
  /** Answered sends per effective HTTP method (every send counted, not distinct operations; unsent methods absent). */
  readonly verbsSent: Readonly<Record<string, number>>
}

/** The ledger's raw route lists (complete, unclipped, first-seen order; nothing joined or subtracted, never a gate). */
export interface RouteLedgerCoverage {
  readonly liveRoutes: readonly LiveRoute[]
  readonly sentRoutes: readonly SentRoute[]
  readonly discoveredRoutes: readonly DiscoveredRoute[]
}

export type WireAnomalyKind =
  | StatusSplitKind
  | 'multi_persona_write'
  | 'foreign_canary'
  | 'redirect_canary'
  | 'vertical_canary'
  | 'unexplored_template'
  | 'wire_leak_unconfirmed'

/** Where an anomaly's wire evidence lives: an explore round (replayed `--from w<N>:r<M>`) or a browser capture line. */
export type WireAnomalyOrigin =
  | { readonly kind: 'round'; readonly workerId: string; readonly roundId: string }
  | { readonly kind: 'browser'; readonly visit: string; readonly line: number }

/** One bound, unretired wire anomaly on one exact `(method, pathTemplate)` (raw wire values, never a verdict). */
export interface WireAnomaly {
  readonly kind: WireAnomalyKind
  readonly method: string
  readonly pathTemplate: string
  /** Host fact-log exchange ids (browser: `<visit>#L<line>` capture refs) the anomaly rests on; never empty. */
  readonly exchangeIds: readonly string[]
  readonly origin: WireAnomalyOrigin
  /** Raw wire values: sightings with their attested auth tag, canary owners, redirect origin, auto-matrix note. */
  readonly detail: string
}

/** One explore round's non-exchange outputs to fold: its auto-matrix rows and the run's browser wire index. */
export interface RouteLedgerRoundFold {
  readonly workerId: string
  readonly roundId: string
  readonly autoMatrix: readonly ExploreAutoMatrixRow[]
  /** Host path of the run-shared `wire-index.jsonl` (`null` before the run plane exists). */
  readonly wireIndexFile: string | null
}

/**
 * Whose answers a status split sets apart, each its own fact and lead (one never consumes the other's):
 * `authentication_split`, an unauthenticated sighting against one in another status bucket; `principal_split`,
 * attested authenticated sightings only.
 */
export type StatusSplitKind = 'authentication_split' | 'principal_split'

export type RouteLedgerFactKind = StatusSplitKind | 'multi_persona_write'

/** One cross-round differential on one exact `(method, pathTemplate)`; `sightings` in first-seen order. */
export interface RouteLedgerFact {
  readonly kind: RouteLedgerFactKind
  readonly method: string
  readonly pathTemplate: string
  readonly sightings: readonly RouteSighting[]
}

/** The differentials one fold newly opened (`[]`: nothing changed across rounds). */
export interface RouteLedgerDelta {
  readonly roundId: string
  readonly facts: readonly RouteLedgerFact[]
  /** What the run had drawn on the round's operations before it, from every tapped hop (floor and proofs included). */
  readonly prior: readonly ExplorePriorRow[]
  /** The universes the round's sends reached (`RoundHops.universes`). */
  readonly universes: readonly RouteUniverse[]
}

/** One explore round to fold: its exchanges, the run's configured persona count, and the run plane host dir. */
export interface RouteLedgerFold {
  readonly workerId: string
  readonly roundId: string
  readonly exchanges: readonly ExploreScriptExchange[]
  readonly personaCount: number
  /** Host directory of the run-shared plane (`/kovo-shared`) the JSONL line lands in. */
  readonly plane: string
}

export interface SwarmRouteLedgerOptions {
  readonly target: string
  readonly counter: (name: string, delta?: number) => void
  /** The run's attested persona roster (`SwarmFloorPersona`): tags each sighting `authenticated`. */
  readonly personas: readonly LedgerPersona[]
  /** Receives each bound, unretired anomaly exactly once (the host-authored `wire_fact` board lead). */
  readonly onAnomaly: (anomaly: WireAnomaly) => void
}
