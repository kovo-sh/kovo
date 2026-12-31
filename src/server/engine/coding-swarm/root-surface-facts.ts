/**
 * The raw host surface facts the Root reads (split out of `root-orchestration.ts`): the read-only half of the host port
 * and its two projections, the per-turn `[host progress]` footer facts and the named frontier lists on every
 * `[worker events]` push. Pure reads of live host state: no counter is merged, no list is clipped and nothing here gates a tool call.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { LabCopyState } from '../../core/ports/lab-copy-state.ts'
import type { MainPartMoney } from '../../core/ports/llm-spend.ts'
import { anchoredDirShareOf, type LiveSourceDirs } from './live-source-dirs.ts'
import type { PersonaSendTally } from './persona-auth-401-rate.ts'
import type { PersonaExchangeCount } from './persona-exchange-coverage.ts'
import {
  boardLeadRows,
  openLeadSplitOf,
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
import { openOperationOf, tracedSinksOn } from './board-frontier.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { RouteLedgerTally } from './seam-surface-adapter.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'
import {
  namedOpenRowsOf,
  openActedOf,
  type OpenOperationRow,
  openRedirectedOf,
  opNamesOf,
  unprovedServedOf,
  untriedWritesOf,
} from './unproved-operations.ts'

/**
 * What is left to try, by name: the lists whose changes each `[worker events]` push carries. Their counts, and other
 * facts, are on the `[host progress]` line. Facts, never a hold.
 */
export interface RootFrontier {
  /** Every write answered `2xx`, or only by a `302` / `303`, whose access claim no prove round reached a verdict on (`untriedWritesOf`). */
  readonly untriedServedWrites: readonly string[]
  /**
   * Every other such write with a family no prove round reached a verdict on, and those families:
   * `PATCH /a/:id (input_execution,header_contract)`.
   */
  readonly untriedFamilyWrites: readonly string[]
  /** Every read answered `2xx` whose access claim is still open (`unprovedServedOf`). */
  readonly unprovedServedReads: readonly string[]
  /** Every state-changing operation something named and no request reached (`MethodSiblings.unsentMutating`). */
  readonly unsentMutatingOps: readonly string[]
  /** Every other operation something named and no request reached (`MethodSiblings.unsentSourceReads`). */
  readonly unsentSourceReads: readonly string[]
  /** Every operation an answered page's `<form>` submits to that no request reached (`MethodSiblings.unsentForms`). */
  readonly unsentForms: readonly string[]
  /** Every method an `Allow` header declared that no request used on that path (`MethodSiblings.unsentAllowed`). */
  readonly unsentAllowed: readonly string[]
  /** The operations answered by a redirect and never `2xx` whose access claim is still open. */
  readonly unprovedRedirectOps: readonly string[]
  /** `<kind> <field> (<file>:<line>)` of every declared GraphQL root field no answered request has shown a path for. */
  readonly unplacedGraphqlOps: readonly string[]
  /**
   * Every operation with an open family beside access control that acted on a request or issued a credential, or where a
   * prove round ran and left it open, a marker crossed personas or a declared parameter is unsent, and those families.
   * A row stays while its access claim is settled: `GET /a (input_execution,header_contract)`.
   */
  readonly unprovedNonAuthzOps: readonly string[]
}

/** The live host facts behind the Root's footer and frontier (reads only). */
export interface RootSurfaceHost {
  /** Running sub-workers. */
  activeChildren(): number
  /** The running agents without a container of their own, and those whose container is still to open (host memory). */
  workerLeases(): WorkerLeases
  /** Whether the run's first lab copy, which `kovo-run` waits for, is being prepared right now. */
  labCopy(): LabCopyState
  /** Settled sub-worker reports not pushed to the Root yet. */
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
  /** The `open` leads that name a verified source line and an operation that served or carried out a request (`servedLeadRowsOf`). */
  servedLeads(open: readonly BoardLeadRow[]): readonly ServedLeadRow[]
  /** Every raw operation row, mount sighting, anchored directory and spec / sibling-file fact (`route-coverage.json`). */
  routeCoverage(): RouteCoverageFacts
  spendUsd(): number
  /** What the Root and its workers may still spend: sizes the workers, and is every `left` the Root reads. */
  mainPartMoney(): MainPartMoney
  elapsedSec(): number
  counter(name: string, delta?: number): void
}

/** One read of the Root's surface: the live host and board, plus what the orchestrator itself resolved. */
export interface RootSurface {
  readonly host: RootSurfaceHost
  readonly board: SwarmBoard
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
    money: host.mainPartMoney(),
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

/** The families still open on a row beside access control. */
const nonAuthzFamiliesOf = (r: OpenOperationRow): readonly string[] =>
  r.outstandingProofFamilies.filter(family => family !== 'authz')

/** {@link RootFrontier.unprovedNonAuthzOps}. The ledger already dropped each family a verdict settled, so no code is read here. */
function unprovedNonAuthzOf({
  open,
  tracedSinks,
}: Pick<RouteLedgerTally, 'open' | 'tracedSinks'>): string[] {
  const acted = new Set(openActedOf(open))
  const isTraced = (r: OpenOperationRow): boolean => {
    const named = openOperationOf(r)
    return named !== null && tracedSinksOn(named.op, tracedSinks).length > 0
  }
  // Only an answer that issued a credential asks either family.
  const hasIssued = (r: OpenOperationRow): boolean =>
    r.outstandingProofFamilies.some(f => f === 'cross_site' || f === 'protocol_state')
  const isSent = (r: OpenOperationRow): boolean => Object.keys(r.answeringPersonas).length > 0
  const rows = open.filter(
    r =>
      nonAuthzFamiliesOf(r).length > 0 &&
      (acted.has(r) ||
        hasIssued(r) ||
        r.proveAttempts > 0 ||
        isTraced(r) ||
        (isSent(r) && r.unsentParams.names.length > 0)),
  )
  return opNamesOf(namedOpenRowsOf(rows)).map(
    (name, i) => `${name} (${nonAuthzFamiliesOf(rows[i]!).join(',')})`,
  )
}

/** The names of operations no request reached: none has shown a served-id parameter. */
const unsentNamesOf = (
  rows: readonly { readonly op: string; readonly origin: CanonicalOrigin }[],
): string[] =>
  opNamesOf(rows.map(({ op, origin }) => ({ op, origin, wireObservedServedIdParams: [] })))

/** The named lists of one surface tally, unclipped. */
export function rootFrontierOf({
  open,
  siblings,
  unplacedGraphql,
  tracedSinks,
}: RouteLedgerTally): RootFrontier {
  const untried = namedOpenRowsOf(untriedWritesOf(open))
  const isAccessUntried = (r: OpenOperationRow): boolean => r.untriedProofFamilies.includes('authz')
  const otherwiseUntried = untried.filter(r => !isAccessUntried(r))
  return {
    untriedServedWrites: opNamesOf(untried.filter(isAccessUntried)),
    untriedFamilyWrites: opNamesOf(otherwiseUntried).map(
      (name, i) => `${name} (${otherwiseUntried[i]!.untriedProofFamilies.join(',')})`,
    ),
    unprovedServedReads: opNamesOf(
      namedOpenRowsOf(unprovedServedOf(open).filter(r => !isStateChangingMethod(r.method))),
    ),
    unsentMutatingOps: unsentNamesOf(siblings.unsentMutating),
    unsentSourceReads: unsentNamesOf(siblings.unsentSourceReads),
    unsentForms: unsentNamesOf(siblings.unsentForms),
    unsentAllowed: unsentNamesOf(
      siblings.unsentAllowed.flatMap(({ origin, path, methods }) =>
        methods.map(method => ({ op: `${method} ${path}`, origin })),
      ),
    ),
    unprovedRedirectOps: opNamesOf(
      namedOpenRowsOf(
        openRedirectedOf(open).filter(r => r.outstandingProofFamilies.includes('authz')),
      ),
    ),
    unplacedGraphqlOps: unplacedGraphql.map(
      ({ opType, field, declaringFile, line }) => `${opType} ${field} (${declaringFile}:${line})`,
    ),
    unprovedNonAuthzOps: unprovedNonAuthzOf({ open, tracedSinks }),
  }
}
