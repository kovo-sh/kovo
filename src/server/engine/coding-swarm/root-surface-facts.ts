/**
 * The raw host surface facts the Root reads (split out of `root-orchestration.ts`): the read-only half of the host port
 * and its two projections, the per-turn `[host progress]` footer facts and the named frontier lists on every
 * `[worker events]` push. Pure reads of live host state: no counter is merged, no list is clipped and nothing here gates a tool call.
 */
import type { LabCopyState } from '../../core/ports/lab-copy-state.ts'
import type { MainPartMoney } from '../../core/ports/llm-spend.ts'
import { anchoredDirShareOf, type LiveSourceDirs } from './live-source-dirs.ts'
import type { PersonaSendTally } from './persona-auth-401-rate.ts'
import type { PersonaExchangeCount } from './persona-exchange-coverage.ts'
import {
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
import { isTracedRow } from './board-frontier.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { RouteLedgerTally } from './seam-surface-adapter.ts'
import {
<<<<<<< HEAD
  formatConfirmedFootholdsLine,
  formatPolicySealedFootholdsLine,
  formatUnsentOpWithGuard,
  guardNoteOf,
=======
  formatPolicySealedFootholdsLine,
  probedUnservedOf,
>>>>>>> main
  unsentNamesOf,
} from './root-open-work-lines.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'
import {
  namedOpenRowsOf,
  openActedOf,
  type OpenOperationRow,
  openRedirectedOf,
  opNamesOf,
  openServedOf,
  owesAnswerFamily,
  owingOf,
  untriedWritesOf,
} from './unproved-operations.ts'

/**
 * What is left to try, by name: the lists whose changes each `[worker events]` push carries. Their counts, and other
 * facts, are on the `[host progress]` line; the unsent reads are on the `[host facts]` lines of every turn
 * (`RootOpenWork`) alone. Facts, never a hold.
 */
export interface RootFrontier {
  /** Every write answered `2xx`, or only by a `302` / `303`, whose access claim no prove round reached a verdict on (`untriedWritesOf`). */
  readonly untriedServedWrites: readonly string[]
  /**
   * Every other such write with a family no prove round reached a verdict on, and those families:
   * `PATCH /a/:id (input_execution,header_contract)`.
   */
  readonly untriedFamilyWrites: readonly string[]
  /** Every read answered `2xx` whose access claim is still open. */
  readonly unprovedServedReads: readonly string[]
<<<<<<< HEAD
  /** Every operation an answered page's `<form>` submits to that no request reached (`MethodSiblings.unsentForms`), with its guard note. */
=======
  /** Every state-changing operation something named and no request reached (`MethodSiblings.unsentMutating`). */
  readonly unsentMutating: readonly string[]
  /**
   * Every open operation sent to that the app acted on no request of, with what each persona drew and who is untested:
   * `GET /a (answered=ada:403 untested=anonymous,bob)`.
   */
  readonly probedUnservedOps: readonly string[]
  /** Every operation an answered page's `<form>` submits to that no request reached (`MethodSiblings.unsentForms`). */
>>>>>>> main
  readonly unsentForms: readonly string[]
  /** Every method an `Allow` header declared that no request used on that path (`MethodSiblings.unsentAllowed`). */
  readonly unsentAllowed: readonly string[]
  /** The operations answered by a redirect and never `2xx` whose access claim is still open. */
  readonly unprovedRedirectOps: readonly string[]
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
  /** Running auditors (`LiveWorkerSlots.activeAuditors`). */
  readonly activeAuditors: number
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
    activeAuditors: s.activeAuditors,
    openLeads: openLeadSplitOf(open.map(r => r.lead.oracle)),
    servedLeads: host.servedLeads(open),
    maxChildren: s.maxChildren,
    labCopy: host.labCopy(),
    idleSlots: Math.max(0, s.maxChildren - activeChildren),
    uncollectedReports: host.uncollectedReports(),
    provesRun: host.provesRun(),
    confirmed: host.confirmed(),
    confirmedFootholds: formatConfirmedFootholdsLine(board.leads.confirmations),
    policySealedFootholds: formatPolicySealedFootholdsLine(board.leads.sealedFootholds),
    transportErrorUnresolved: host.unresolvedTransportErrorProves(),
    rejectSplit: host.proveRejects().split,
    forbidden: host.forbiddenShare(),
    personaExchanges: host.personaExchanges(),
    authenticatedSends: host.authenticatedPersonaSends(),
    surfaceCollapse: targetSurfaceCollapseFact(board, n => host.counter(n)),
    boardLeads: board.leads.rows().length,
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
  const isSent = (r: OpenOperationRow): boolean => Object.keys(r.answeringPersonas).length > 0
  const rows = open.filter(
    r =>
      nonAuthzFamiliesOf(r).length > 0 &&
      (acted.has(r) ||
        owesAnswerFamily(r) ||
        r.proveAttempts > 0 ||
        isTracedRow(r, tracedSinks) ||
        (isSent(r) && r.params.kind === 'declared' && r.params.unsent.names.length > 0)),
  )
  return opNamesOf(namedOpenRowsOf(rows)).map(
    (name, i) => `${name} (${nonAuthzFamiliesOf(rows[i]!).join(',')})`,
  )
}

/** Each form operation no request reached, with the guard note of the source route it names. */
function unsentFormNamesOf({
  unsentForms,
  unsentMutating,
}: RouteLedgerTally['siblings']): string[] {
  const notes = new Map(
    unsentMutating.map(w => [`${w.origin} ${w.op}`, guardNoteOf(w.guardNotes)] as const),
  )
  return unsentNamesOf(unsentForms).map((name, i) => {
    const { origin, op } = unsentForms[i]!
    return formatUnsentOpWithGuard(name, notes.get(`${origin} ${op}`) ?? null)
  })
}

/** The named lists of one surface tally, unclipped. */
export function rootFrontierOf({
  open,
  probedUnserved,
  siblings,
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
      namedOpenRowsOf(
        owingOf(openServedOf(open), 'authz').filter(r => !isStateChangingMethod(r.method)),
      ),
    ),
<<<<<<< HEAD
    unsentForms: unsentFormNamesOf(siblings),
=======
    unsentMutating: unsentNamesOf(siblings.unsentMutating),
    probedUnservedOps: [...probedUnservedOf(probedUnserved)].map(
      ([name, facts]) => `${name} (${facts})`,
    ),
    unsentForms: unsentNamesOf(siblings.unsentForms),
>>>>>>> main
    unsentAllowed: unsentNamesOf(
      siblings.unsentAllowed.flatMap(({ origin, path, methods }) =>
        methods.map(method => ({ op: `${method} ${path}`, origin })),
      ),
    ),
    unprovedRedirectOps: opNamesOf(namedOpenRowsOf(owingOf(openRedirectedOf(open), 'authz'))),
    unprovedNonAuthzOps: unprovedNonAuthzOf({ open, tracedSinks }),
  }
}
