/**
 * The Root's raw finish telemetry (C87 M2, Harness Law #3): the per-turn `[host progress]` footer, the run-scoped
 * prove tallies it reads, and the `/kovo-shared/finish-facts.json` spill a `finish_scan` call writes. Raw facts only:
 * no threshold, no share cap, no list clipping and no gate. `finish_scan` is held solely by the structural
 * children-in-flight fact (`root-orchestration.ts`); the model's disposition is advisory and recorded beside the
 * receipt-derived `hostVerified` (`confirmed > 0`), so the jq-able spill carries every list in full.
 */
import { join } from 'node:path'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { ROOT_TERMINAL_DISPOSITIONS } from './coordinator-tool-surface.ts'
import { ROOT_FOOTER_KEYS, STANDING_FOOTER_KEYS, type RootFooterKey } from './host-facts.ts'
import { renderPersonaAuth401Counts, type PersonaSendTally } from './persona-auth-401-rate.ts'
import { renderPersonaExchanges, type PersonaExchangeCount } from './persona-exchange-coverage.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import type { SourceModulesProgress } from './root-orchestration.ts'
import { proveDispositionOf } from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import {
  isStateChangingOp,
  opShapeOf,
  writeSiblingShapesOf,
  templateOf,
  type WriteFootholdJoin,
} from './route-write-siblings.ts'
import type { RouteLedgerCoverage, RouteLedgerTally, RouteStrataGap } from './swarm-route-ledger.ts'
import type { SwarmBoardEvent } from './swarm-board.ts'
import type { ThrashRoute } from './root-route-probe-coverage.ts'
import type { WorkerModeCounts } from './worker-mode.ts'

/** A `finish_scan` disposition argument the tool schema admits. */
export const isDisposition = (v: unknown): v is TerminalDisposition =>
  ROOT_TERMINAL_DISPOSITIONS.some(d => d === v)

/** A kernel tally split by the shared non-AuthZ oracle classifier (`isSwarmNonAuthzOracle`). */
export interface OracleClassSplit {
  readonly authz: number
  readonly nonAuthz: number
}

export const splitTotal = (s: OracleClassSplit): number => s.authz + s.nonAuthz

/** `N (authz=A non_authz=B)`: the raw footer rendering of one split tally. */
export const renderSplit = (s: OracleClassSplit): string =>
  `${splitTotal(s)} (authz=${s.authz} non_authz=${s.nonAuthz})`

/** Prove keys (`oracle` + `opId`, else `pathTemplate`) whose LATEST verdict is a transport failure (`http_error`). */
export class ProveTransportErrorLedger {
  private readonly open = new Set<string>()

  settle(input: ProofScriptInput, outcome: ProofScriptOutcome): void {
    const key = `${input.oracle} ${input.opId ?? outcome.pathTemplate ?? ''}`
    if (outcome.errorClass === 'http_error') this.open.add(key)
    else this.open.delete(key)
  }

  unresolved(): number {
    return this.open.size
  }
}

/** One machine reject code and the settled non-dry-run proves that ended on it. */
export interface RejectClassCount {
  readonly code: string
  readonly count: number
}

/** Settled non-confirmed proves by disposition (`proveDispositionOf`): the footer's `reject_split(...)`. */
export interface RejectSplit {
  readonly notApplicable: number
  readonly noRound: number
  readonly hostUnarmed: number
  readonly kernelOpen: number
  readonly transient: number
}

/** The run's prove rejects as the Root reads them: the disposition split. */
export interface ProveRejectFacts {
  readonly split: RejectSplit
}

/**
 * Every non-confirmed, non-dry-run prove: its machine reject code (`classifyProveSettlement`) keyed by code, and its
 * disposition split.
 */
export class ProveRejectTally {
  private readonly counts = new Map<string, number>()
  private readonly split = {
    notApplicable: 0,
    noRound: 0,
    hostUnarmed: 0,
    kernelOpen: 0,
    transient: 0,
  }

  settle(input: Pick<ProofScriptInput, 'oracle' | 'opId'>, outcome: ProofScriptOutcome): void {
    if (outcome.confirmed) return
    const disposition = proveDispositionOf(input, outcome)
    const { reasonCode } = disposition
    if (reasonCode !== null) this.counts.set(reasonCode, (this.counts.get(reasonCode) ?? 0) + 1)
    switch (disposition.kind) {
      // unreachable: a `confirmed` outcome returned above (a receipt-less one classifies as `host_unarmed`)
      case 'confirmed':
        return
      case 'not_applicable':
        this.split.notApplicable += 1
        break
      case 'no_round':
        this.split.noRound += 1
        break
      case 'host_unarmed':
        this.split.hostUnarmed += 1
        break
      case 'kernel_open':
        this.split.kernelOpen += 1
        break
      case 'transient':
        this.split.transient += 1
        break
      default:
        assertNever(disposition.kind, 'ProveDispositionKind')
    }
  }

  /** Codes more than one prove ended on, most frequent first (ties in code order). */
  repeated(): RejectClassCount[] {
    return [...this.counts]
      .filter(([, count]) => count > 1)
      .map(([code, count]) => ({ code, count }))
      .sort((a, b) => b.count - a.count || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0))
  }

  facts(): ProveRejectFacts {
    return { split: { ...this.split } }
  }
}

/** The run ledger's brokered explore / floor sends and how many the target answered HTTP 403. */
export interface ForbiddenShare {
  readonly forbidden: number
  readonly sends: number
}

/** Raw facts of one `[host progress]` footer (read live by the Root orchestrator every turn). */
export interface RootFooterFacts {
  readonly budgetUsd: number
  readonly spendUsd: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
  readonly activeChildren: number
  /** The running sub-workers by mode (`active_finders`, `active_provers`). */
  readonly activeModes: WorkerModeCounts
  /** Unsettled board leads no running worker follows (`unassigned_leads`; an observed count, never a gate). */
  readonly unassignedLeads: number
  readonly maxChildren: number
  /** Settled sub-worker reports `wait_for_workers` has not delivered yet (`uncollected_reports`). */
  readonly uncollectedReports: number
  readonly provesRun: OracleClassSplit
  readonly confirmed: OracleClassSplit
  readonly transportErrorUnresolved: number
  readonly rejectSplit: RejectSplit
  readonly forbidden: ForbiddenShare
  readonly personaExchanges: readonly PersonaExchangeCount[]
  readonly authenticatedSends: readonly PersonaSendTally[]
  /** The target-surface collapse segment (`targetSurfaceCollapseFact`, `''` when none). */
  readonly surfaceCollapse: string
  /** `kovo-board lead` notes posted on the run board so far (the host never marks one covered or settled). */
  readonly boardLeads: number
  readonly tier0Open: number
  readonly sourceModules: SourceModulesProgress
  /** Raw route-ledger operation counts, shown even at zero (`route_ledger`; `null`: no ledger bound). */
  readonly routeLedger: RouteLedgerTally | null
  /** Route families observed on the wire that no settled prove named (`SwarmRouteLedger.unprobedRouteFamilies`). */
  readonly unprobedRouteFamilies: number
  /** `RouteCoverageFacts.unprovedLive2xxOps` rows (`unproved_2xx_ops`). */
  readonly unproved2xxOps: number
  /** Distinct operations with a `missing_strata` `RouteCoverageFacts.routeStrataGaps` row (`untested_strata_ops`). */
  readonly untestedStrataOps: number
  /** `RouteCoverageFacts.unprobedRoutes` rows (`unprobed_routes`). */
  readonly unprobedRoutes: number
  /** The `unprobedRoutes` rows whose method is not `GET` / `HEAD` / `OPTIONS` (`unprobed_write_routes`). */
  readonly unprobedWriteRoutes: number
  /** `RouteCoverageFacts.redirected_writes` rows (`redirected_writes`). */
  readonly redirectedWrites: number
  /** `RouteCoverageFacts.notFoundOnlyRoutes` rows (`notfound_only_routes`). */
  readonly notFoundOnlyRoutes: number
  /** Distinct `no_write_sibling` + `observed_read_only_id_route` `routeStrataGaps` ops (`no_write_sibling`). */
  readonly noWriteSiblingOps: number
  /** The first `RouteCoverageFacts.thrashRoutes` row as `N(op)` (`prove_thrash_max`; `null`: none). */
  readonly topThrash: string | null
  /** Path commands read the latest `route-coverage.json` spill at (`null`: none written yet). */
  readonly routeCoverageFile: string | null
}

/** `left=$<usd> (<pct>%) / <sec>s` (`unbounded` budget, `none` deadline). */
function renderRunway(f: RootFooterFacts): string {
  const time = f.secondsLeft === null ? 'none' : `${f.secondsLeft}s`
  if (!(f.budgetUsd > 0) || !Number.isFinite(f.budgetUsd)) return `left=unbounded / ${time}`
  const left = Math.max(0, f.budgetUsd - f.spendUsd)
  return `left=$${left.toFixed(2)} (${Math.round((left / f.budgetUsd) * 100)}%) / ${time}`
}

/** `route_ledger=<discovered>d/<wire_sent>s`, never elided: `0d/0s` (nothing known yet) is not a covered surface. */
const renderRouteLedger = (t: RouteLedgerTally | null): string =>
  t === null ? 'route_ledger=unbound' : `route_ledger=${t.discovered}d/${t.wireSent}s`

/** The standard request methods `verbs_sent` always lists: a `DELETE=0` is the fact, never an omission. */
const STANDARD_VERBS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const

/** `verbs_sent(GET=<n> POST=<n> ...)`: every standard method, zeros included, then any other method sent. */
function renderVerbsSent(t: RouteLedgerTally | null): string {
  if (t === null) return 'verbs_sent=unbound'
  const standard = new Set<string>(STANDARD_VERBS)
  const others = Object.keys(t.verbsSent).filter(m => !standard.has(m))
  const verbs = [...STANDARD_VERBS, ...others.sort()]
  return `verbs_sent(${verbs.map(m => `${m}=${t.verbsSent[m] ?? 0}`).join(' ')})`
}

/** Any `route-coverage.json` list the footer counts, `untouchedDirs` included, is non-empty (its `route_coverage` pointer is worth reading). */
const routeCoverageOpen = (f: RootFooterFacts): boolean =>
  f.unproved2xxOps +
    f.untestedStrataOps +
    f.unprobedRoutes +
    f.redirectedWrites +
    f.notFoundOnlyRoutes +
    f.noWriteSiblingOps >
    0 ||
  f.sourceModules.dirsTouched < f.sourceModules.dirsTotal ||
  f.topThrash !== null

const isWriteOp = (op: string): boolean => !isReplaySafeReadMethod(op.split(' ', 1)[0])

/** A live-`2xx` GET and its discovered-but-unsent state-changing siblings, one `METHOD /template` per method. */
export interface NoWriteSiblingRow extends WriteFootholdJoin {
  readonly op: string
}

/** `METHOD /template` rows whose method is not a replay-safe read (GET / HEAD / OPTIONS): `unprobed_write_routes`. */
export const unprobedWriteRouteCount = (routes: readonly string[]): number =>
  routes.filter(isWriteOp).length

/** `METHOD /shape` of one op: the method-exact shape key two spellings of one operation share. */
const opShapeKey = (op: string): string => `${op.slice(0, op.indexOf(' '))} ${opShapeOf(op)}`

/**
 * The `unprobed_write_routes` rows by name (`METHOD /template`, complete), risk-first: (a) parameterized write
 * siblings of a live-`2xx` GET that is also a repeated non-confirming read prove (`thrashRoutes`), (b) every other
 * live-`2xx`-anchored write sibling (`no_write_sibling` rows), (c) the remaining unprobed writes; each group in
 * ledger order. An ordering only, never a filter or a gate.
 */
export function unprobedWriteRoutesOf(f: RouteCoverageFacts): string[] {
  const live = new Set(noWriteSiblingRowsOf(f).flatMap(r => r.unsentWriteSiblings.map(opShapeKey)))
  const thrashedShapes = new Set(
    f.thrashRoutes
      .filter(t => !isStateChangingOp(t.op))
      .flatMap(t => writeSiblingShapesOf(templateOf(t.op))),
  )
  const groupOf = (op: string): number => {
    if (!live.has(opShapeKey(op))) return 2
    const shape = opShapeOf(op)
    return thrashedShapes.has(shape) && shape.includes('{id}') ? 0 : 1
  }
  const writes = f.unprobedRoutes.filter(isWriteOp)
  return [0, 1, 2].flatMap(g => writes.filter(op => groupOf(op) === g))
}

/** One rendered footer segment: its key and its exact text (`key=value`, `key(...)` or the runway). */
interface RootFooterSegment {
  readonly key: RootFooterKey
  readonly text: string
}

/** A segment rendered by a sibling module with its own leading space (`''` = elided). */
const spaced = (key: RootFooterKey, text: string): RootFooterSegment[] =>
  text === '' ? [] : [{ key, text: text.trimStart() }]

/** `key=value`, elided (lossless) while the value is `0`. */
const counted = (key: RootFooterKey, n: number): RootFooterSegment[] =>
  n === 0 ? [] : [{ key, text: `${key}=${n}` }]

/**
 * The footer's segments in render order. Elided segments (`active_finders`, `active_provers`, `unassigned_leads`,
 * `uncollected_reports`, `transport_error_unresolved`, `reject_split`, `status_403`,
 * `board_leads`, `unprobed_route_families`, `unproved_2xx_ops`, `untested_strata_ops`,
 * `unprobed_routes`, `unprobed_write_routes`, `notfound_only_routes`, `no_write_sibling`, `prove_thrash_max`) are lossless `0`s / `none` (`route_coverage` is elided with all of
 * them and every source directory touched, or before the first spill). `proves_run`, `dirs_touched` (`0/0` on a black-box
 * run), `redirected_writes` and `verbs_sent` always render, zeros included.
 */
function rootFooterSegments(f: RootFooterFacts): RootFooterSegment[] {
  const { forbidden: s, rejectSplit: r } = f
  const pct = s.sends > 0 ? Math.round((100 * s.forbidden) / s.sends) : 0
  const rejects = r.notApplicable + r.noRound + r.hostUnarmed + r.kernelOpen + r.transient
  const { inspected, total, dirsTouched, dirsTotal } = f.sourceModules
  return [
    { key: 'left', text: renderRunway(f) },
    { key: 'active_children', text: `active_children=${f.activeChildren}` },
    ...counted('active_finders', f.activeModes.finder),
    ...counted('active_provers', f.activeModes.prover),
    ...counted('unassigned_leads', f.unassignedLeads),
    {
      key: 'idle_worker_slots',
      text: `idle_worker_slots=${Math.max(0, f.maxChildren - f.activeChildren)}`,
    },
    { key: 'max_children', text: `max_children=${f.maxChildren}` },
    ...counted('uncollected_reports', f.uncollectedReports),
    { key: 'proves_run', text: `proves_run=${renderSplit(f.provesRun)}` },
    { key: 'confirmed', text: `confirmed=${renderSplit(f.confirmed)}` },
    ...counted('transport_error_unresolved', f.transportErrorUnresolved),
    ...(rejects === 0
      ? []
      : [
          {
            key: 'reject_split' as const,
            text:
              `reject_split(not_applicable=${r.notApplicable} no_round=${r.noRound} ` +
              `host_unarmed=${r.hostUnarmed} kernel_open=${r.kernelOpen} transient=${r.transient})`,
          },
        ]),
    ...(s.forbidden > 0 && s.sends > 0
      ? [{ key: 'status_403' as const, text: `status_403=${s.forbidden}/${s.sends} (${pct}%)` }]
      : []),
    ...spaced('persona_exchanges', renderPersonaExchanges(f.personaExchanges)),
    ...spaced('persona_401', renderPersonaAuth401Counts(f.authenticatedSends)),
    ...spaced('target_surface_collapsed', f.surfaceCollapse),
    ...counted('board_leads', f.boardLeads),
    { key: 'tier0_open', text: `tier0_open=${f.tier0Open}` },
    { key: 'source_modules', text: `source_modules=${inspected}/${total}` },
    { key: 'dirs_touched', text: `dirs_touched=${dirsTouched}/${dirsTotal}` },
    { key: 'route_ledger', text: renderRouteLedger(f.routeLedger) },
    ...counted('unprobed_route_families', f.unprobedRouteFamilies),
    ...counted('unproved_2xx_ops', f.unproved2xxOps),
    ...counted('untested_strata_ops', f.untestedStrataOps),
    ...counted('unprobed_routes', f.unprobedRoutes),
    ...counted('unprobed_write_routes', f.unprobedWriteRoutes),
    { key: 'redirected_writes', text: `redirected_writes=${f.redirectedWrites}` },
    { key: 'verbs_sent', text: renderVerbsSent(f.routeLedger) },
    ...counted('notfound_only_routes', f.notFoundOnlyRoutes),
    ...counted('no_write_sibling', f.noWriteSiblingOps),
    ...(f.topThrash === null
      ? []
      : [{ key: 'prove_thrash_max' as const, text: `prove_thrash_max=${f.topThrash}` }]),
    ...(!routeCoverageOpen(f) || f.routeCoverageFile === null
      ? []
      : [{ key: 'route_coverage' as const, text: `route_coverage=${f.routeCoverageFile}` }]),
  ]
}

/** The full footer (every host notice and the first `[host progress]` line of a session read it whole). */
export function renderRootFooter(f: RootFooterFacts): string {
  return rootFooterSegments(f)
    .map(seg => seg.text)
    .join(' ')
}

/**
 * Split a rendered footer back into its segments: a space-separated token opens a new segment iff it starts with a
 * {@link RootFooterKey} followed by `=` or `(` (the closed key vocabulary; no value token starts that way), so
 * `segments.map(text).join(' ')` is the footer byte-for-byte.
 */
function splitRootFooter(footer: string): RootFooterSegment[] {
  const out: { key: RootFooterKey; text: string }[] = []
  for (const token of footer.split(' ')) {
    const key = ROOT_FOOTER_KEYS.find(k => token.startsWith(`${k}=`) || token.startsWith(`${k}(`))
    const last = out.at(-1)
    if (key !== undefined) out.push({ key, text: token })
    else if (last !== undefined) last.text += ` ${token}`
    else throw new Error(`splitRootFooter: footer opens with a non-key token: ${token}`)
  }
  return out
}

/** The Root's per-session footer baseline: each shown segment's text by key (empty = a fresh session). */
export interface RootFooterDeltaState {
  readonly prev: ReadonlyMap<string, string>
}

/** A fresh session's baseline: its first `[host progress]` footer carries every segment. */
export const FRESH_ROOT_FOOTER: RootFooterDeltaState = { prev: new Map() }

/** Segments repeated on every delta while present ({@link STANDING_FOOTER_KEYS}). */
const isStandingSegment = (key: RootFooterKey): boolean =>
  STANDING_FOOTER_KEYS.some(standing => standing === key)

/**
 * The per-turn footer delta (Law 3 raw facts on the append-only tail, never a prefix rewrite): every segment whose
 * text changed since `state`, then each previously shown segment now elided as `<key>=none` (zero / cleared). The
 * `left` runway (remaining budget % and wall) and the standing segments ({@link isStandingSegment}) ride EVERY delta, changed or not:
 * the raw facts the Root weighs each turn are never elided into an older turn's footer.
 */
export function renderRootFooterDelta(
  footer: string,
  state: RootFooterDeltaState,
): { readonly text: string; readonly state: RootFooterDeltaState } {
  const next = new Map<string, string>()
  const out: string[] = []
  for (const seg of splitRootFooter(footer)) {
    if (seg.key === 'left') {
      out.push(seg.text)
      continue
    }
    next.set(seg.key, seg.text)
    if (isStandingSegment(seg.key) || state.prev.get(seg.key) !== seg.text) out.push(seg.text)
  }
  for (const key of state.prev.keys()) if (!next.has(key)) out.push(`${key}=none`)
  return { text: out.join(' '), state: { prev: next } }
}

/**
 * One `kovo-board lead` note (the `board_leads` footer count + `wait_for_workers.openLeads` row): its exact route /
 * oracle anchor and its text (bounded at the board entry ceiling, `SWARM_BOARD_ENTRY_TEXT_MAX_BYTES`) so the Root can
 * re-dispatch it without re-reading the board history. Raw board facts only: whether a lead is covered or settled is
 * the Root's judgment from worker reports and confirmations, never a host-side claim fold.
 */
export interface OpenBoardLead {
  readonly seq: number
  readonly workerId: string
  readonly targetArea: string
  readonly route: string | null
  readonly oracle: string | null
  readonly text: string
}

/** Every `kovo-board lead` note in `events` (board order), as its row without the note's `kind` / `audience` tags. */
export function boardLeadRows(events: readonly SwarmBoardEvent[]): OpenBoardLead[] {
  const rows: OpenBoardLead[] = []
  for (const e of events)
    if (e.kind === 'note' && e.audience === 'lead') {
      const { kind: _note, audience: _lead, ...row } = e
      rows.push(row)
    }
  return rows
}

/** The spill doc on the run-shared plane (`/kovo-shared/finish-facts.json`, the latest `finish_scan` call). */
export const FINISH_FACTS_FILE = 'finish-facts.json'

/** One `finish_scan` call's raw facts: the model's advisory disposition beside every host list, unclipped. */
export interface FinishFacts<Lead> {
  readonly disposition: TerminalDisposition
  readonly status: 'accepted' | 'held_children_in_flight'
  /** Host-derived from kernel receipts alone: `confirmed > 0`. */
  readonly hostVerified: boolean
  readonly footer: RootFooterFacts
  readonly elapsedSec: number
  readonly repeatedRejectClasses: readonly RejectClassCount[]
  /** Every `kovo-board lead` note on the run board (board order). */
  readonly boardLeads: readonly OpenBoardLead[]
  /** The open frontier, every row of every tier (ledger frontier order). */
  readonly tier0Open: readonly Lead[]
}

/** Atomically (re)write the spill; returns the path commands read it at. */
export function writeFinishFacts<Lead>(plane: RunSharedPlane, facts: FinishFacts<Lead>): string {
  mkdirShared(plane.hostDir)
  const json = `${JSON.stringify(facts, null, 2)}\n`
  writeFileAtomic(join(plane.hostDir, FINISH_FACTS_FILE), json, SHARED_FILE_MODE)
  return join(plane.mountedAt, FINISH_FACTS_FILE)
}

/** The route-coverage spill on the run-shared plane (`/kovo-shared/route-coverage.json`, latest round fold / finish). */
export const ROUTE_COVERAGE_FILE = 'route-coverage.json'

/**
 * The run's raw route-coverage matrix: the ledger's queries, the untouched source directories and the prove thrash
 * tally (`ProveThrashTally.routes`), unclipped.
 */
export interface RouteCoverageFacts extends RouteLedgerCoverage {
  readonly untouchedDirs: readonly string[]
  readonly thrashRoutes: readonly ThrashRoute[]
}

/** Distinct operations carrying a `kind` strata gap row (raw: complete, never a gate). */
const strataGapOps = (f: RouteLedgerCoverage, kind: RouteStrataGap['kind']): string[] => [
  ...new Set(f.routeStrataGaps.filter(g => g.kind === kind).map(g => g.op)),
]

const strataGapOpCount = (f: RouteLedgerCoverage, kind: RouteStrataGap['kind']): number =>
  strataGapOps(f, kind).length

/** Distinct operations missing a configured stratum (the footer's `untested_strata_ops`). */
export const untestedStrataOpCount = (f: RouteLedgerCoverage): number =>
  strataGapOpCount(f, 'missing_strata')

/** Distinct live-`2xx` GETs with a discovered write sibling never sent, by name (`GET /template`). */
export const noWriteSiblingOpsOf = (f: RouteLedgerCoverage): string[] =>
  strataGapOps(f, 'no_write_sibling')

/** Every live-`2xx` GET joined with its unsent write siblings (`no_write_sibling` rows, ledger order). */
export const noWriteSiblingRowsOf = (f: RouteLedgerCoverage): NoWriteSiblingRow[] =>
  f.routeStrataGaps.flatMap(g => {
    if (g.kind !== 'no_write_sibling') return []
    const { kind: _kind, ...row } = g
    return [row]
  })

/** Spec-less live-`2xx` id GETs no state-changing method was sent on (`observed_read_only_id_route` rows). */
export const observedReadOnlyIdRoutesOf = (f: RouteLedgerCoverage): string[] =>
  strataGapOps(f, 'observed_read_only_id_route')

/** Distinct live-`2xx` GETs with an unsent (discovered or, spec-less, wire-observed) write sibling (`no_write_sibling`). */
export const noWriteSiblingOpCount = (f: RouteLedgerCoverage): number =>
  noWriteSiblingOpsOf(f).length + observedReadOnlyIdRoutesOf(f).length

/** Atomically (re)write `route-coverage.json` (every field of `facts`); returns the path commands read it at. */
export function writeRouteCoverage(plane: RunSharedPlane, facts: RouteCoverageFacts): string {
  mkdirShared(plane.hostDir)
  const json = `${JSON.stringify(facts, null, 2)}\n`
  writeFileAtomic(join(plane.hostDir, ROUTE_COVERAGE_FILE), json, SHARED_FILE_MODE)
  return join(plane.mountedAt, ROUTE_COVERAGE_FILE)
}
