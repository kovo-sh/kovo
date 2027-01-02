/**
 * What the engine reads off the run's one surface ledger, as plain rows: the `route-coverage.json` rows, the footer's
 * counts, and one explore round's fold and the differentials it opened. Types, and the one spelling of the open-work
 * counts: `RunSurfaceAdapter` owns the state.
 */
import type {
  DeclaredParamSlot,
  ObservedMountFact,
  ShownSettlement,
  SurfaceAnswer,
  SurfaceDiscoverySource,
  SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ExplorePriorRow, ExploreScriptExchange } from '../../core/ports/kovo-scan-runtime.ts'
import type { OpenOperationRow } from './unproved-operations.ts'
import type { OpenWorkRow } from './open-work-rows.ts'
import type { TracedSink } from './board-frontier.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import type {
  GetOnlyPathRow,
  MethodSiblings,
  OperationReachState,
  UnsentAllowedRow,
  UnsentOperationRow,
} from './method-sibling-frontier.ts'
import type { RouteLedgerFactKind } from './seam-surface-anomaly.ts'
import type { SourceRead } from './source-read-ranges.ts'
import type { RouteUniverse } from './swarm-hop-tap.ts'

/**
 * A file that holds a registered route's handler. One registered route says nothing of the file's other handlers, so the
 * count stands beside the lines the run was served, and the model judges whether the file is done.
 */
export interface RouteFileRow {
  readonly path: string
  /** Distinct operations registered at a line of it. */
  readonly registeredOperations: number
  /** `null`: the host saw no line of it in any `bash` result. */
  readonly read: SourceRead | null
}

/** A proof as `route-coverage.json` spells it: the claims beside the verdict, and no exchange of its rounds. */
export type ShownProof = Omit<SurfaceProof, 'verdict'> & {
  readonly verdict: ShownSettlement
  readonly sealedClaims?: readonly string[]
}

export function shownProofOf({ verdict, ...proof }: SurfaceProof): ShownProof {
  if (verdict.kind !== 'policy_sealed') return { ...proof, verdict }
  const { kind, outcome, sealed } = verdict
  const claims = sealed.kind === 'unnamed' ? {} : { sealedClaims: sealed.claims }
  return { ...proof, ...claims, verdict: { kind, outcome } }
}

/** One operation of the run's surface as `route-coverage.json` lists it: every raw fact the ledger holds on it. */
export interface SurfaceOperationRow {
  /** `METHOD /template[?dispatch][#protocol-op]`, parameters and ids as `:id`. */
  readonly op: string
  readonly origin: CanonicalOrigin
  /** How far the run got on it: never sent, sent and never served, or acted on. */
  readonly state: OperationReachState
  /** What named it (`[]`: only the wire did). */
  readonly sources: readonly SurfaceDiscoverySource[]
  /** The request parameters a spec declares there (`[]`: none, or no spec names it). */
  readonly paramSlots: readonly DeclaredParamSlot[]
  /** Each distinct answer: who asked, whether authenticated, and the exchange that shows it. */
  readonly authEvidence: readonly SurfaceAnswer[]
  readonly proofs: readonly ShownProof[]
  readonly liveExemplar: string | null
}

/** Every operation (first-seen order), mount sighting and raw spec / file fact: complete, unclipped, never a gate. */
export interface SurfaceCoverage {
  readonly operations: readonly SurfaceOperationRow[]
  readonly mounts: readonly ObservedMountFact[]
  /** Every operation with a proof family still open: the `OP` rows of `kovo-board open`, claimed ones included. */
  readonly open_operations: readonly OpenOperationRow[]
  /** `MethodSiblings`: writes nobody sent, paths only `GET` tried, and server-declared methods nobody tried. */
  readonly unsent_mutating_ops: readonly UnsentOperationRow[]
  /** Every other operation something named and no request reached, spelled as `unsent_mutating_ops` spells its rows. */
  readonly unsent_source_reads: readonly UnsentOperationRow[]
  readonly get_only_paths: readonly GetOnlyPathRow[]
  readonly unsent_allowed_methods: readonly UnsentAllowedRow[]
  /** `RunSurfaceSnapshot.declaredSpecOps` plus the unplaced GraphQL operations, spelled as the footer spells it. */
  readonly declared_spec_ops: number
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplaced_graphql_operations: readonly DeclaredGraphqlRow[]
  /** `RunSurfaceSnapshot.unanchoredSiblingFiles`: every path the footer's count stands for. */
  readonly unanchored_sibling_files: readonly string[]
  readonly route_files: readonly RouteFileRow[]
}

/**
 * What is left to try, so `0` everywhere is an exhausted surface. `unprovedInputExecutionCount` keeps an operation of
 * several inputs: a verdict there speaks for the one it probed.
 */
export interface SurfaceWorkCounts {
  /** Writes answered `2xx`, or only by a `302` / `303` that is no sign-in bounce, whose access claim no prove round reached a verdict on (`untriedWritesOf`). */
  readonly untriedWritesCount: number
  /** State-changing operations something named and no request reached (`MethodSiblings.unsentMutating`). */
  readonly unsentMutatingCount: number
  /** Source-declared non-mutating operations no request reached (`MethodSiblings.unsentSourceReads`). */
  readonly unsentSourceReadsCount: number
  /** Every write answered `2xx` whose access claim is still open, the untried ones so answered included. */
  readonly unsettledWritesCount: number
  /** Every read answered `2xx` whose access claim is still open. */
  readonly unprovedReadsCount: number
  /** Operations answered by a redirect and never `2xx` whose access claim is still open. */
  readonly unprovedRedirectsCount: number
  /** Every operation of `openActedOf` with an input no prove settled, whether or not its access claim is. */
  readonly unprovedInputExecutionCount: number
  /** Every operation answered `2xx`, or only by a redirect, whose response headers no prove settled, whether or not its access claim is. */
  readonly unprovedHeaderContractCount: number
  /** Every operation an answer of which asks that family, still open there (`askedProofFamiliesOf`). */
  readonly unprovedCrossSiteCount: number
  readonly unprovedProtocolStateCount: number
  /** The writes with an open input or header claim on which no prove round of that family reached a verdict. */
  readonly untriedInputExecutionWritesCount: number
  readonly untriedHeaderContractWritesCount: number
  /** Declared GraphQL root fields no answered request has shown a path for. */
  readonly unplacedGraphqlCount: number
}

/** The surface's counts beside the board's. */
export interface OpenWorkCounts extends SurfaceWorkCounts {
  /** Board leads nobody settled. */
  readonly openLeadsCount: number
}

/**
 * `untried_2xx_writes=<n> unsent_mutating_ops=<n> ... open_leads=<n>`: counts only, never a path. Zero counts are left out,
 * and `null` says nothing is left.
 */
export function renderOpenWorkCounts(c: OpenWorkCounts): string | null {
  const counted = (key: string, n: number): string => (n > 0 ? `${key}=${n}` : '')
  const segments = [
    counted('untried_2xx_writes', c.untriedWritesCount),
    counted('unsent_mutating_ops', c.unsentMutatingCount),
    counted('unsent_source_reads', c.unsentSourceReadsCount),
    counted('unsettled_2xx_writes', c.unsettledWritesCount),
    counted('unproved_2xx_reads', c.unprovedReadsCount),
    counted('unproved_3xx_ops', c.unprovedRedirectsCount),
    counted('unproved_input_execution', c.unprovedInputExecutionCount),
    counted('unproved_header_contract', c.unprovedHeaderContractCount),
    counted('unproved_cross_site', c.unprovedCrossSiteCount),
    counted('unproved_protocol_state', c.unprovedProtocolStateCount),
    counted('untried_input_execution_writes', c.untriedInputExecutionWritesCount),
    counted('untried_header_contract_writes', c.untriedHeaderContractWritesCount),
    counted('unplaced_graphql_ops', c.unplacedGraphqlCount),
    counted('open_leads', c.openLeadsCount),
  ].filter(Boolean)
  return segments.length === 0 ? null : segments.join(' ')
}

/** Raw surface counts (the footer's `siblings`, `open_work`, and `route_ledger` through `unanchored_sibling_files`) and the route files. */
export interface RouteLedgerTally {
  /** Every operation with a proof family still open, beside its path's others (`openWorkRowsOf`). */
  readonly open: readonly OpenWorkRow[]
  /** Distinct operations something named. */
  readonly discovered: number
  /** Distinct operations a request reached. */
  readonly wireSent: number
  /** The open rows of those the app acted on no request of (`probedUnservedRowsOf`). */
  readonly probedUnserved: readonly OpenWorkRow[]
  /** Distinct operations something named and no request reached. */
  readonly unsent: number
  /** Distinct operations the wire served (`isServedAnswer`) or answered `3xx`. */
  readonly live: number
  /** Answered sends per effective HTTP method (every send counted, not distinct operations; unsent methods absent). */
  readonly verbsSent: Readonly<Record<string, number>>
  /** Paths `GET` was sent to and no state-changing method was. */
  readonly getOnlyPaths: number
  /** Paths whose server declared a method in `Allow` that no request used there. */
  readonly unsentAllowedPaths: number
  /** The rows behind `unsent_mutating_ops`, `get_only_paths` and `unsent_allowed_methods`. */
  readonly siblings: MethodSiblings
  /** Distinct operations a declared or served spec names, the unplaced GraphQL ones included. */
  readonly declaredSpecOps: number
  /** Files beside a route's handler file that hold no registered route. */
  readonly unanchoredSiblingFiles: number
  readonly routeFiles: readonly RouteFileRow[]
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplacedGraphql: readonly DeclaredGraphqlRow[]
  /** Markers one persona's write stored and another persona's later read showed. */
  readonly tracedSinks: readonly TracedSink[]
  readonly openWork: SurfaceWorkCounts
}

/** One cross-round differential on one exact operation; `sightings` in first-seen order. */
export interface RouteLedgerFact {
  readonly kind: RouteLedgerFactKind
  /** `METHOD /template`, the template absolute off the run's target. */
  readonly route: string
  readonly sightings: readonly SurfaceAnswer[]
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
