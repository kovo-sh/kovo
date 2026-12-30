/**
 * What the engine reads off the run's one surface ledger, as plain rows: the `route-coverage.json` rows, the footer's
 * counts, and one explore round's fold and the differentials it opened. Types, and the one spelling of the open-work
 * counts: `RunSurfaceAdapter` owns the state.
 */
import type {
  DeclaredParamSlot,
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceDiscoverySource,
  SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ExplorePriorRow, ExploreScriptExchange } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  CrossPersonaRow,
  OpenOperationRow,
  PartlyJudgedRow,
  RedirectOnlyRow,
  RefusedCollectionRow,
  SinglePersonaRow,
  UnprovedOperationRow,
  UnprovedTally,
} from './unproved-operations.ts'
import type { SourceDirRow, TracedSink } from './board-frontier.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import type {
  GetOnlyPathRow,
  MethodSiblings,
  UnsentAllowedRow,
  UnsentMutatingRow,
} from './method-sibling-frontier.ts'
import type { RouteLedgerFactKind } from './seam-surface-anomaly.ts'
import type { RouteUniverse } from './swarm-hop-tap.ts'

/** One operation of the run's surface as `route-coverage.json` lists it: every raw fact the ledger holds on it. */
export interface SurfaceOperationRow {
  /** `METHOD /template[?dispatch][#protocol-op]`, parameters and ids as `:id`. */
  readonly op: string
  readonly origin: CanonicalOrigin
  /** `unsent`: something named it and no request reached it yet. */
  readonly state: 'unsent' | 'sent'
  /** What named it (`[]`: only the wire did). */
  readonly sources: readonly SurfaceDiscoverySource[]
  /** The request parameters a spec declares there (`[]`: none, or no spec names it). */
  readonly paramSlots: readonly DeclaredParamSlot[]
  /** Each distinct answer: who asked, whether authenticated, and the exchange that shows it. */
  readonly authEvidence: readonly SurfaceAnswer[]
  readonly proofs: readonly SurfaceProof[]
  readonly liveExemplar: string | null
}

/** Every operation (first-seen order), mount sighting and raw spec / file fact: complete, unclipped, never a gate. */
export interface SurfaceCoverage {
  readonly operations: readonly SurfaceOperationRow[]
  readonly mounts: readonly ObservedMountFact[]
  /** `UnprovedOperations`, spelled as the footer spells each count. */
  readonly unproved_source_routes: readonly UnprovedOperationRow[]
  readonly unproved_cross_persona_2xx: readonly CrossPersonaRow[]
  readonly unproved_single_persona_2xx: readonly SinglePersonaRow[]
  readonly unproved_redirect_only: readonly RedirectOnlyRow[]
  readonly unproved_delete_beside_collection_403: readonly RefusedCollectionRow[]
  readonly partly_judged: readonly PartlyJudgedRow[]
  /** Every operation with a proof family still open: the `OP` rows of `kovo-board open`, claimed ones included. */
  readonly open_operations: readonly OpenOperationRow[]
  /** `MethodSiblings`: writes nobody sent, paths only `GET` tried, and server-declared methods nobody tried. */
  readonly unsent_mutating_ops: readonly UnsentMutatingRow[]
  readonly get_only_paths: readonly GetOnlyPathRow[]
  readonly unsent_allowed_methods: readonly UnsentAllowedRow[]
  /** `RunSurfaceSnapshot.declaredSpecOps` plus the unplaced GraphQL operations, spelled as the footer spells it. */
  readonly declared_spec_ops: number
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplaced_graphql_operations: readonly DeclaredGraphqlRow[]
  /** `RunSurfaceSnapshot.unanchoredSiblingFiles`: every path the footer's count stands for. */
  readonly unanchored_sibling_files: readonly string[]
  /** Directories holding a file the code graph indexed and no file a verified anchor names (`null`: no graph). */
  readonly unvisited_graph_dirs: readonly string[] | null
  /** Source files the code graph indexed, or has no grammar for, that no verified anchor names (`null`: no graph). */
  readonly unvisited_graph_files: readonly string[] | null
  /** Every indexed directory with its raw file counts: the `DIR` rows of `kovo-board open` (`null`: no graph). */
  readonly source_dirs: readonly SourceDirRow[] | null
  /** The handlers no verified anchor names in the files one does (`null`: no graph). */
  readonly unread_handlers: readonly UnreadHandlerRow[] | null
}

/** One function no indexed code calls (`GraphHandler`), at the line that names it. */
export interface UnreadHandlerRow {
  readonly path: string
  readonly line: number
  readonly name: string
}

/** One directory of a registered route's handler that still holds unread source files. */
export interface UnreadSiblingDir {
  /** Spelled as `dirOf`. */
  readonly dir: string
  readonly unreadCount: number
  /** The first unread file in path order: one concrete place to start, never a rank. */
  readonly sample: string
  /**
   * Distinct operations with a handler in `dir` that this run saw answered `2xx`, as spelled or under a mount
   * the app named. `0`: no such answer was joined to the directory, never proof that it is unserved.
   */
  readonly served2xxRoutes: number
}

/**
 * What is left to try, so `0` everywhere is an exhausted surface. `unprovedInputExecutionCount` keeps an operation of
 * several inputs: a verdict there speaks for the one it probed.
 */
export interface SurfaceWorkCounts {
  /** Writes answered `2xx`, or only by a `302` / `303`, whose access claim no prove round reached a verdict on (`untriedWritesOf`). */
  readonly untriedWritesCount: number
  /** State-changing operations something named and no request reached (`MethodSiblings.unsentMutating`). */
  readonly unsentMutatingCount: number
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
  /** The writes among each of the two on which no prove round of that family reached a verdict. */
  readonly untriedInputExecutionWritesCount: number
  readonly untriedHeaderContractWritesCount: number
  /** Declared GraphQL root fields no answered request has shown a path for. */
  readonly unplacedGraphqlCount: number
  /** Code-graph source files beside a registered route's handler that no anchor and no command named. */
  readonly unreadSiblingsTotal: number
  /** The directories holding them. */
  readonly unreadSiblingDirCount: number
  /** Code-graph directories none of whose files an anchor or a command named. */
  readonly unreadDirsCount: number
  /** The other code-graph directories still holding a file neither named, or an unread handler. */
  readonly partlyReadDirsCount: number
  /** Handlers no anchor names, in the code-graph files some anchor does. */
  readonly unreadHandlersCount: number
}

/** The surface's counts beside the board's. */
export interface OpenWorkCounts extends SurfaceWorkCounts {
  /** Board leads nobody settled: every open one for the Root, a sub-worker's own for that sub-worker. */
  readonly openLeadsCount: number
}

/**
 * `untried_2xx_writes=<n> unsent_mutating_ops=<n> ... unread_siblings=<m> in <k> dirs unread_dirs=<d>
 * partly_read_dirs=<p> unread_handlers=<h> open_leads=<n>`: counts only, never a path. Zero counts are left out, and `null` says nothing is left (a run without a ready code graph
 * has no unread count).
 */
export function renderOpenWorkCounts(c: OpenWorkCounts): string | null {
  const counted = (key: string, n: number): string => (n > 0 ? `${key}=${n}` : '')
  const siblings = counted('unread_siblings', c.unreadSiblingsTotal)
  const segments = [
    counted('untried_2xx_writes', c.untriedWritesCount),
    counted('unsent_mutating_ops', c.unsentMutatingCount),
    counted('unsettled_2xx_writes', c.unsettledWritesCount),
    counted('unproved_2xx_reads', c.unprovedReadsCount),
    counted('unproved_3xx_ops', c.unprovedRedirectsCount),
    counted('unproved_input_execution', c.unprovedInputExecutionCount),
    counted('unproved_header_contract', c.unprovedHeaderContractCount),
    counted('untried_input_execution_writes', c.untriedInputExecutionWritesCount),
    counted('untried_header_contract_writes', c.untriedHeaderContractWritesCount),
    counted('unplaced_graphql_ops', c.unplacedGraphqlCount),
    siblings === '' ? '' : `${siblings} in ${c.unreadSiblingDirCount} dirs`,
    counted('unread_dirs', c.unreadDirsCount),
    counted('partly_read_dirs', c.partlyReadDirsCount),
    counted('unread_handlers', c.unreadHandlersCount),
    counted('open_leads', c.openLeadsCount),
  ].filter(Boolean)
  return segments.length === 0 ? null : segments.join(' ')
}

/** Raw surface counts (the footer's `unproved_*`, `siblings`, and `route_ledger` through `unvisited_graph_files`). */
export interface RouteLedgerTally {
  /** Operations no kernel round has judged yet, by what is known of them. */
  readonly unproved: UnprovedTally
  /** Distinct operations something named. */
  readonly discovered: number
  /** Distinct operations a request reached. */
  readonly wireSent: number
  /** Distinct operations something named and no request reached. */
  readonly unsent: number
  /** Distinct operations the wire answered `2xx` / `3xx`. */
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
  /** Unvisited over indexed code-graph directories and files (`null`: the run has no ready graph). */
  readonly codeGraph: UnvisitedGraphTally | null
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplacedGraphql: readonly DeclaredGraphqlRow[]
  /** Markers one persona's write stored and another persona's later read showed. */
  readonly tracedSinks: readonly TracedSink[]
  readonly openWork: SurfaceWorkCounts
  /** The rows behind `openWork.unreadSiblingsTotal`, in path order (`[]` without a ready graph). */
  readonly unreadSiblingDirs: readonly UnreadSiblingDir[]
  /** The rows behind `openWork.partlyReadDirsCount` and `openWork.unreadHandlersCount` (`[]` without a ready graph). */
  readonly partlyReadDirs: readonly string[]
  readonly unreadHandlers: readonly UnreadHandlerRow[]
}

/** The counts behind `unvisited_graph_dirs` / `unvisited_graph_files`. */
export interface UnvisitedGraphTally {
  readonly unvisitedDirs: number
  readonly indexedDirs: number
  readonly unvisitedFiles: number
  readonly indexedFiles: number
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
