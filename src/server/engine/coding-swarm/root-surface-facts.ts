/**
 * The raw host surface facts the Root reads (split out of `root-orchestration.ts`): the read-only half of the host port
 * and its two projections, the per-turn `[host progress]` footer facts and the summary on every `wait_for_workers`
 * result. Pure reads of live host state: no counter is merged, no list is clipped and nothing here gates a tool call.
 */
import type { LabCopyState } from '../../core/ports/lab-copy-state.ts'
import { anchoredDirShareOf, type LiveSourceDirs } from './live-source-dirs.ts'
import type { PersonaSendTally } from './persona-auth-401-rate.ts'
import type { PersonaExchangeCount } from './persona-exchange-coverage.ts'
import {
  boardLeadRows,
  openLeadSplitOf,
  unprovedServedReadsOf,
  type ForbiddenShare,
  type OracleClassSplit,
  type RejectSplit,
  type RootFooterFacts,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import type { ServedLeadRow } from './served-lead-rows.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import type { WorkerLeases } from './run-artifacts.ts'
import type { RefusedWriteRow } from './refused-write-lead.ts'
import type { RouteLedgerTally } from './seam-surface-adapter.ts'
import { renderOpenWorkCounts, type UnreadSiblingDir } from './surface-rows.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'
import { opNamesOf } from './unproved-operations.ts'

/** The raw host summary on every `wait_for_workers` result (counts, a path and the unproved served operations by name). */
export interface RootHostSummary {
  readonly activeChildren: number
  readonly maxChildren: number
  /** Distinct operations the wire answered `2xx` / `3xx` (`RouteLedgerTally.live`). */
  readonly liveRoutes: number
  /** Paths `GET` was sent to and no state-changing method was (`get_only_paths`). */
  readonly getOnlyPaths: number
  /** Paths whose server declared an `Allow` method no request used there (`unsent_allowed_methods`). */
  readonly unsentAllowedPaths: number
  /** Path the latest `route-coverage.json` spill is read at (`null`: none written yet). */
  readonly routeCoverageFile: string | null
  /** Answered sends per HTTP method (`RouteLedgerTally.verbsSent`; a method nobody sent is absent). */
  readonly verbsSent: Readonly<Record<string, number>>
  readonly spendUsd: number
  readonly budgetUsd: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
  /** The footer's `open_work` counts (`renderOpenWorkCounts`; `null`: nothing left to try). */
  readonly openWork: string | null
  /** Every write answered `2xx` that no prove round was sent on, by name (`UnprovedOperations.untriedWrites`): never a hold. */
  readonly untriedServedWrites: readonly string[]
  /** The route directories still holding unread source files, in path order. */
  readonly unreadSiblingDirs: readonly UnreadSiblingDir[]
  /** Every read answered `2xx` with no settled access prove, by name (`unprovedServedReadsOf`): a fact, never a hold. */
  readonly unprovedServedReads: readonly string[]
  /** The unproved operations, reads and writes, never answered `2xx` to two personas in one state universe (`SinglePersonaRow`). */
  readonly singlePersonaServedOps: readonly string[]
}

/** The live host facts behind the Root's footer and wait summary (reads only). */
export interface RootSurfaceHost {
  /** Running sub-workers. */
  activeChildren(): number
  /** The running sub-workers without a container of their own, and how the next one opens (host-memory accounting). */
  workerLeases(): WorkerLeases
  /** Whether the run's first lab copy, which `kovo-run` waits for, is being prepared right now. */
  labCopy(): LabCopyState
  /** Settled sub-worker reports `waitForWorkers` has not delivered to the Root yet. */
  uncollectedReports(): number
  /** Kernel prove calls the run has made so far (any worker, any verdict). */
  provesRun(): OracleClassSplit
  /** Kernel-confirmed findings on the run board so far (Root + sub-workers). */
  confirmed(): OracleClassSplit
  /** Prove keys whose latest verdict is still a brokered-send transport failure (`ProveTransportErrorLedger`). */
  unresolvedTransportErrorProves(): number
  /** Settled non-dry-run prove rejects by disposition (`ProveRejectTally.facts`). */
  proveRejects(): { readonly split: RejectSplit }
  /** The run ledger's brokered sends and their HTTP 403 answers (`status_403` in `hostFacts`). */
  forbiddenShare(): ForbiddenShare
  /** Host-attested authenticated personas' brokered sends and HTTP 401 answers (`persona_401`). */
  authenticatedPersonaSends(): readonly PersonaSendTally[]
  /** Every configured persona's brokered sends in roster order, `0`s included (`persona_exchanges`). */
  personaExchanges(): readonly PersonaExchangeCount[]
  /** Refused shared-explore writes no isolated round has sent since, registration order. */
  refusedWrites(): readonly RefusedWriteRow[]
  /** Source directories a verified `file:line` anchor of the run names, sorted (`[]` on a black-box run). */
  anchoredDirs(): readonly string[]
  /** All checkout directories holding a live code line (`anchored_dirs` total). */
  liveSourceDirs(): LiveSourceDirs
  /** Raw operation, send, spec and route-file counts of the run's surface ledger. */
  surfaceTally(): RouteLedgerTally
  /** The `open` leads that name a verified source line and an operation answered `2xx` (`servedLeadRowsOf`). */
  servedLeads(open: readonly BoardLeadRow[]): readonly ServedLeadRow[]
  /** Every raw operation row, mount sighting, anchored directory and spec / sibling-file fact (`route-coverage.json`). */
  routeCoverage(): RouteCoverageFacts
  spendUsd(): number
  elapsedSec(): number
  counter(name: string, delta?: number): void
}

/** One read of the Root's surface: the live host and board, plus what the orchestrator itself resolved. */
export interface RootSurface {
  readonly host: RootSurfaceHost
  readonly board: SwarmBoard
  readonly budgetUsd: number
  /** Live sub-worker ceiling (`LiveMaxSubWorkers.maxChildren`). */
  readonly maxChildren: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
  /** Path of the latest `route-coverage.json` spill (`null`: none written yet). */
  readonly routeCoverageFile: string | null
}

/** The footer facts over the board's `events`. */
export function rootFooterFactsOf(
  s: RootSurface,
  events: readonly SwarmBoardEvent[],
): RootFooterFacts {
  const { host, board } = s
  const activeChildren = host.activeChildren()
  const open = board.leads.openRows()
  return {
    budgetUsd: s.budgetUsd,
    spendUsd: host.spendUsd(),
    secondsLeft: s.secondsLeft,
    activeChildren,
    openLeads: openLeadSplitOf(open.map(r => r.lead.oracle)),
    servedLeads: host.servedLeads(open),
    maxChildren: s.maxChildren,
    labCopy: host.labCopy(),
    idleSlots: Math.max(0, s.maxChildren - activeChildren),
    uncollectedReports: host.uncollectedReports(),
    provesRun: host.provesRun(),
    confirmed: host.confirmed(),
    transportErrorUnresolved: host.unresolvedTransportErrorProves(),
    rejectSplit: host.proveRejects().split,
    forbidden: host.forbiddenShare(),
    personaExchanges: host.personaExchanges(),
    authenticatedSends: host.authenticatedPersonaSends(),
    surfaceCollapse: targetSurfaceCollapseFact(board, n => host.counter(n)),
    boardLeads: boardLeadRows(events).length,
    refusedWrites: host.refusedWrites().length,
    anchoredDirs: anchoredDirShareOf(host.anchoredDirs(), host.liveSourceDirs()),
    surface: host.surfaceTally(),
    routeCoverageFile: s.routeCoverageFile,
  }
}

/** The raw facts a `wait_for_workers` result closes with. */
export function rootHostSummaryOf(s: RootSurface): RootHostSummary {
  const { host } = s
  const surface = host.surfaceTally()
  return {
    activeChildren: host.activeChildren(),
    maxChildren: s.maxChildren,
    liveRoutes: surface.live,
    getOnlyPaths: surface.getOnlyPaths,
    unsentAllowedPaths: surface.unsentAllowedPaths,
    routeCoverageFile: s.routeCoverageFile,
    verbsSent: surface.verbsSent,
    spendUsd: host.spendUsd(),
    budgetUsd: s.budgetUsd,
    secondsLeft: s.secondsLeft,
    openWork: renderOpenWorkCounts(surface.openWork),
    untriedServedWrites: opNamesOf(surface.unproved.rows.untriedWrites),
    unreadSiblingDirs: surface.unreadSiblingDirs,
    unprovedServedReads: opNamesOf(unprovedServedReadsOf(surface.unproved)),
    singlePersonaServedOps: opNamesOf(surface.unproved.rows.singlePersona2xx),
  }
}
