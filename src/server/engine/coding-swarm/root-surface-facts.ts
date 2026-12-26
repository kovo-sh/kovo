/**
 * The raw host surface facts the Root reads (split out of `root-orchestration.ts`): the read-only half of the host port
 * and its two projections, the per-turn `[host progress]` footer facts and the summary on every `wait_for_workers`
 * result. Pure reads of live host state: no counter is merged, no list is clipped and nothing here gates a tool call.
 */
import { anchoredDirShareOf, type LiveSourceDirs } from './live-source-dirs.ts'
import type { PersonaSendTally } from './persona-auth-401-rate.ts'
import type { PersonaExchangeCount } from './persona-exchange-coverage.ts'
import {
  boardLeadRows,
  openLeadSplitOf,
  type ForbiddenShare,
  type OracleClassSplit,
  type ProveRejectFacts,
  type RootFooterFacts,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import type { FinderLeases } from './run-artifacts.ts'
import type { RefusedWriteRow } from './refused-write-lead.ts'
import type { RouteLedgerTally } from './seam-surface-adapter.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'
import type { WorkerModeCounts } from './worker-mode.ts'

/** The raw host summary on every `wait_for_workers` result (counts and a path; the lists stay on disk). */
export interface RootHostSummary {
  readonly activeChildren: number
  readonly maxChildren: number
  /** Finders the Root spawned that still wait for a slot. */
  readonly queuedFinders: number
  /** Open board leads still waiting for the prover the host starts on each. */
  readonly queuedProvers: number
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
}

/** The live host facts behind the Root's footer and wait summary (reads only). */
export interface RootSurfaceHost {
  /** Running sub-workers. */
  activeChildren(): number
  /** The same running sub-workers, by mode. */
  activeModes(): WorkerModeCounts
  /** The running finders without a container of their own, and how the next one opens (host-memory accounting). */
  finderLeases(): FinderLeases
  /** Settled sub-worker reports `waitForWorkers` has not delivered to the Root yet. */
  uncollectedReports(): number
  /** Kernel prove calls the run has made so far (any worker, any verdict). */
  provesRun(): OracleClassSplit
  /** Kernel-confirmed findings on the run board so far (Root + sub-workers). */
  confirmed(): OracleClassSplit
  /** Prove keys whose latest verdict is still a brokered-send transport failure (`ProveTransportErrorLedger`). */
  unresolvedTransportErrorProves(): number
  /** Settled non-dry-run prove rejects by disposition (`ProveRejectTally.facts`). */
  proveRejects(): ProveRejectFacts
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
  /** The checkout's git-tracked directories holding a live code line (`anchored_dirs` total). */
  liveSourceDirs(): LiveSourceDirs
  /** Raw operation, send, spec and route-file counts of the run's surface ledger. */
  surfaceTally(): RouteLedgerTally
  /** Every raw operation row, mount sighting, anchored directory and spec / sibling-file fact (`route-coverage.json`). */
  routeCoverage(): RouteCoverageFacts
  spendUsd(): number
  elapsedSec(): number
  counter(name: string): void
}

/** One read of the Root's surface: the live host and board, plus what the orchestrator itself resolved. */
export interface RootSurface {
  readonly host: RootSurfaceHost
  readonly board: SwarmBoard
  readonly budgetUsd: number
  /** Live sub-worker ceiling (`LiveMaxSubWorkers.maxChildren`). */
  readonly maxChildren: number
  /** Finders holding or waiting for a slot: provers never count against the Root's own spawns. */
  readonly finderLoad: number
  readonly queuedFinders: number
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
  return {
    budgetUsd: s.budgetUsd,
    spendUsd: host.spendUsd(),
    secondsLeft: s.secondsLeft,
    activeChildren: host.activeChildren(),
    activeModes: host.activeModes(),
    queuedFinders: s.queuedFinders,
    queuedProvers: board.leads.proverQueue().length,
    openLeads: openLeadSplitOf(board.leads.openRows().map(r => r.lead.oracle)),
    maxChildren: s.maxChildren,
    idleSlots: Math.max(0, s.maxChildren - s.finderLoad),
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
    queuedFinders: s.queuedFinders,
    queuedProvers: s.board.leads.proverQueue().length,
    liveRoutes: surface.live,
    getOnlyPaths: surface.getOnlyPaths,
    unsentAllowedPaths: surface.unsentAllowedPaths,
    routeCoverageFile: s.routeCoverageFile,
    verbsSent: surface.verbsSent,
    spendUsd: host.spendUsd(),
    budgetUsd: s.budgetUsd,
    secondsLeft: s.secondsLeft,
  }
}
