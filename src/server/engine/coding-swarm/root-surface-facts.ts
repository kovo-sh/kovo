/**
 * The raw host surface facts the Root reads (split out of `root-orchestration.ts`): the read-only half of the host port
 * and its two projections, the per-turn `[host progress]` footer facts and the summary on every `wait_for_workers`
 * result. Pure reads of live host state: no counter is merged, no list is clipped and nothing here gates a tool call.
 */
import type { ObligationOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { PersonaSendTally } from './persona-auth-401-rate.ts'
import type { PersonaExchangeCount } from './persona-exchange-coverage.ts'
import {
  boardLeadRows,
  type ForbiddenShare,
  type OracleClassSplit,
  type ProveRejectFacts,
  type RootFooterFacts,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import type { RouteLedgerTally } from './swarm-route-ledger.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'
import type { WorkerModeCounts } from './worker-mode.ts'

/** One open coverage obligation as raw facts (a structural subset of the host ledger's obligation). */
export interface RootFrontierLead {
  /** Ledger obligation key (`coverageObligationKey`). */
  readonly key: string
  /** Confirmed obligation key that minted this `variant_sweep` row (`null`: not a post-confirm sweep). */
  readonly parentKey: string | null
  readonly method: string
  readonly pathTemplate: string
  readonly oracleFamily: string
  /** Repo-relative handler / entrypoint file (`null` for black-box surfaces). */
  readonly handlerRef: string | null
  /** Settled attempts on the obligation (`0`: no prove ever attempted it; a transient error still counts one). */
  readonly attempts: number
  /** Ledger outcome (`open` / `transient_error` on the pending frontier). */
  readonly outcome: ObligationOutcome
}

/** The open frontier the Root's facts read (every tier, best tier first). */
export interface RootOpenFrontier {
  /** Every obligation still owed an attempt, whatever its tier. */
  readonly tier0Open: readonly RootFrontierLead[]
}

/** Inspected vs seeded source modules (the white-box untouched-surface fact). */
export interface SourceModulesProgress {
  readonly inspected: number
  readonly total: number
  /** Directories holding >= 1 inspected module out of every directory holding one (`dirs_touched`). */
  readonly dirsTouched: number
  readonly dirsTotal: number
}

/** The raw host summary on every `wait_for_workers` result (counts and a path; the lists stay on disk). */
export interface RootHostSummary {
  readonly activeChildren: number
  readonly maxChildren: number
  /** Board leads neither claimed nor settled. */
  readonly unassignedLeads: number
  /** `RouteCoverageFacts.liveRoutes` rows. */
  readonly liveRoutes: number
  /** Path the latest `route-coverage.json` spill is read at (`null`: none written yet). */
  readonly routeCoverageFile: string | null
  readonly spendUsd: number
  readonly budgetUsd: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
}

/** The live host facts behind the Root's footer and wait summary (reads only). */
export interface RootSurfaceHost {
  /** Running + queued sub-workers. */
  activeChildren(): number
  /** The same running sub-workers, by mode. */
  activeModes(): WorkerModeCounts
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
  /** Coverage obligations still owed an attempt (`open` / `transient_error`), in the ledger's frontier order. */
  openFrontier(): RootOpenFrontier
  /** White-box source modules the run has inspected out of the seeded total (`0/0` when none are seeded). */
  sourceModulesProgress(): SourceModulesProgress
  /** Raw live, sent and discovered route lists and the untouched source directories (`route-coverage.json`). */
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
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
  /** Path of the latest `route-coverage.json` spill (`null`: none written yet). */
  readonly routeCoverageFile: string | null
}

/** Board leads neither claimed nor settled. */
const unassignedLeadsOf = (board: SwarmBoard): number => board.leads.openRows().length

/** The footer facts over the board's `events` (`routeLedger`: `null` until the run's ledger is bound). */
export function rootFooterFactsOf(
  s: RootSurface,
  events: readonly SwarmBoardEvent[],
  routeLedger: RouteLedgerTally | null,
): RootFooterFacts {
  const { host, board } = s
  return {
    budgetUsd: s.budgetUsd,
    spendUsd: host.spendUsd(),
    secondsLeft: s.secondsLeft,
    activeChildren: host.activeChildren(),
    activeModes: host.activeModes(),
    unassignedLeads: unassignedLeadsOf(board),
    maxChildren: s.maxChildren,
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
    tier0Open: host.openFrontier().tier0Open.length,
    sourceModules: host.sourceModulesProgress(),
    routeLedger,
    liveRoutes: host.routeCoverage().liveRoutes.length,
    routeCoverageFile: s.routeCoverageFile,
  }
}

/** The raw facts a `wait_for_workers` result closes with. */
export function rootHostSummaryOf(s: RootSurface): RootHostSummary {
  const { host } = s
  return {
    activeChildren: host.activeChildren(),
    maxChildren: s.maxChildren,
    unassignedLeads: unassignedLeadsOf(s.board),
    liveRoutes: host.routeCoverage().liveRoutes.length,
    routeCoverageFile: s.routeCoverageFile,
    spendUsd: host.spendUsd(),
    budgetUsd: s.budgetUsd,
    secondsLeft: s.secondsLeft,
  }
}
