/**
 * The Root's raw finish telemetry (C87 M2, Harness Law #3): the per-turn `[host progress]` footer, the run-scoped
 * prove tallies it reads, and the `/kovo-shared/finish-facts.json` spill a `finish_scan` call writes. Raw facts only:
 * no threshold, no share cap and no gate; the footer counts the long lists, and `kovo-board open` names their operations
 * (`board-frontier.ts`). A held `finish_scan` and the spill name each unproved served write.
 * `finish_scan` is held solely by the structural
 * children-in-flight fact (`root-orchestration.ts`); the model's disposition is advisory and recorded beside the
 * receipt-derived `hostVerified` (`confirmed > 0`), so the jq-able spill carries every list in full.
 */
import { join } from 'node:path'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { LabCopyState } from '../../core/ports/lab-copy-state.ts'
import type { MainPartMoney } from '../../core/ports/llm-spend.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
  writeFileAtomicAsync,
} from '../../core/scratch/shared-plane-files.ts'
import { ROOT_TERMINAL_DISPOSITIONS } from './coordinator-tool-surface.ts'
import type { RootFooterKey } from './host-facts.ts'
import {
  renderPersonaAuth401Counts,
  renderPersonaLoginRedirects,
  type PersonaSendTally,
} from './persona-auth-401-rate.ts'
import { renderPersonaExchanges, type PersonaExchangeCount } from './persona-exchange-coverage.ts'
import { renderAnchoredDirs, type AnchoredDirShare } from './live-source-dirs.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { proveDispositionOf } from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import type { MethodSiblings } from './method-sibling-frontier.ts'
import type { RefusedWriteRow } from './refused-write-lead.ts'
import type {
  RouteLedgerTally,
  SurfaceCoverage,
  UnvisitedGraphTally,
} from './seam-surface-adapter.ts'
import { renderOpenWorkCounts } from './surface-rows.ts'
import { isSwarmNonAuthzOracle } from './swarm-floor.ts'
import type { ServedLeadRow } from './served-lead-rows.ts'
import type { LeadAnchor, SwarmBoardEvent } from './swarm-board.ts'
import {
  isTriedByOthers,
  renderNamedRows,
  type CrossPersonaRow,
  type RedirectOnlyRow,
  type SinglePersonaRow,
  type UnprovedTally,
} from './unproved-operations.ts'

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

/** Open board leads by the oracle each one names, `untagged` when it names none. */
export interface OpenLeadSplit extends OracleClassSplit {
  readonly untagged: number
}

/** The split of the leads naming `oracles` (one entry per lead). */
export function openLeadSplitOf(oracles: readonly (string | null)[]): OpenLeadSplit {
  const tagged = oracles.filter(o => o !== null)
  const nonAuthz = tagged.filter(isSwarmNonAuthzOracle).length
  return { authz: tagged.length - nonAuthz, nonAuthz, untagged: oracles.length - tagged.length }
}

/** ` served_2xx=N [#<lead> <op>; ...]`, every one named, `''` at zero. */
function servedLeadNames(rows: readonly ServedLeadRow[]): string {
  if (rows.length === 0) return ''
  return ` served_2xx=${renderNamedRows(rows.map(r => ({ ...r, op: `#${r.seq} ${r.op}` })))}`
}

/** `open_leads=N (authz=A non_authz=B untagged=C)` and its `served_2xx` leads, elided (lossless) at zero. */
function openLeadSegment(s: OpenLeadSplit, served: readonly ServedLeadRow[]): RootFooterSegment[] {
  const total = splitTotal(s) + s.untagged
  const text = `open_leads=${total} (authz=${s.authz} non_authz=${s.nonAuthz} untagged=${s.untagged})`
  return total === 0 ? [] : [{ key: 'open_leads', text: `${text}${servedLeadNames(served)}` }]
}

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

  facts(): { readonly split: RejectSplit } {
    return { split: { ...this.split } }
  }
}

/** The run ledger's brokered explore sends and how many the target answered HTTP 403. */
export interface ForbiddenShare {
  readonly forbidden: number
  readonly sends: number
}

/** Raw facts of one `[host progress]` footer (read live by the Root orchestrator every turn). */
export interface RootFooterFacts {
  readonly money: MainPartMoney
  readonly spendUsd: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
  readonly activeChildren: number
  /** Board leads in state `open`: not claimed, acquitted or confirmed (raw counts, never a gate). */
  readonly openLeads: OpenLeadSplit
  /** The open leads with a verified source line on an operation answered `2xx` (`served_2xx`), every one. */
  readonly servedLeads: readonly ServedLeadRow[]
  readonly maxChildren: number
  /** The run's first lab copy (`lab_copy`, shown only while it is being prepared). */
  readonly labCopy: LabCopyState
  /** Spawns still admitted (`idle_worker_slots`). */
  readonly idleSlots: number
  /** Settled sub-worker reports not pushed to the Root yet (`uncollected_reports`). */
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
  /** `kovo-board lead` notes posted on the run board so far, whatever their `BoardLeadLifecycle` state. */
  readonly boardLeads: number
  /** Refused shared-explore writes still open (`refused_writes`). */
  readonly refusedWrites: number
  /** Source directories a verified anchor names, of the checkout's live ones (`anchored_dirs`). */
  readonly anchoredDirs: AnchoredDirShare
  /** Raw surface-ledger counts: `unproved_*`, and `route_ledger` through `unvisited_graph_files`. */
  readonly surface: RouteLedgerTally
  /** Path commands read the latest `route-coverage.json` spill at (`null`: none written yet). */
  readonly routeCoverageFile: string | null
}

/** `left=$<usd> (<pct>%) / <sec>s` (`unbounded` budget, `none` deadline); the percentage is of the whole budget. */
function renderRunway(f: RootFooterFacts): string {
  const time = f.secondsLeft === null ? 'none' : `${f.secondsLeft}s`
  if (f.money.kind === 'unlimited') return `left=unbounded / ${time}`
  const { leftUsd, budgetUsd } = f.money
  return `left=$${leftUsd.toFixed(2)} (${Math.round((leftUsd / budgetUsd) * 100)}%) / ${time}`
}

/** `route_ledger=<discovered>d/<wire_sent>s`, never elided: `0d/0s` (nothing known yet) is not a covered surface. */
const renderRouteLedger = (t: RouteLedgerTally): string =>
  `route_ledger=${t.discovered}d/${t.wireSent}s`

/** The standard request methods `verbs_sent` always lists: a `DELETE=0` is the fact, never an omission. */
const STANDARD_VERBS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const

/** `verbs_sent(GET=<n> POST=<n> ...)`: every standard method, zeros included, then any other method sent. */
function renderVerbsSent(t: RouteLedgerTally): string {
  const standard = new Set<string>(STANDARD_VERBS)
  const others = Object.keys(t.verbsSent).filter(m => !standard.has(m))
  const verbs = [...STANDARD_VERBS, ...others.sort()]
  return `verbs_sent(${verbs.map(m => `${m}=${t.verbsSent[m] ?? 0}`).join(' ')})`
}

/** One rendered footer segment: its key and its exact text (`key=value`, `key(...)` or the runway). */
export interface RootFooterSegment {
  readonly key: RootFooterKey
  readonly text: string
}

/** A segment rendered by a sibling module with its own leading space (`''` = elided). */
const spaced = (key: RootFooterKey, text: string): RootFooterSegment[] =>
  text === '' ? [] : [{ key, text: text.trimStart() }]

/** `key=value`, elided (lossless) while the value is `0`. */
const counted = (key: RootFooterKey, n: number): RootFooterSegment[] =>
  n === 0 ? [] : [{ key, text: `${key}=${n}` }]

/** `N (reads=R writes=W untried_by_others=U)`, elided at zero. */
function singlePersonaSegment(rows: readonly SinglePersonaRow[]): RootFooterSegment[] {
  if (rows.length === 0) return []
  const key = 'unproved_single_persona_2xx'
  const writes = rows.filter(r => r.access === 'write').length
  const untried = rows.filter(r => !isTriedByOthers(r)).length
  const split = `reads=${rows.length - writes} writes=${writes} untried_by_others=${untried}`
  return [{ key, text: `${key}=${rows.length} (${split})` }]
}

/** `N (reads=R writes=W)`, elided at zero. */
function accessSegment(
  key: 'unproved_cross_persona_2xx' | 'unproved_redirect_only',
  rows: readonly (CrossPersonaRow | RedirectOnlyRow)[],
): RootFooterSegment[] {
  if (rows.length === 0) return []
  const writes = rows.filter(r => r.access === 'write').length
  const split = `reads=${rows.length - writes} writes=${writes}`
  return [{ key, text: `${key}=${rows.length} (${split})` }]
}

/** `N (sibling_2xx=S)`, elided at zero. */
function unsentMutatingSegment({ unsentMutating: rows }: MethodSiblings): RootFooterSegment[] {
  if (rows.length === 0) return []
  const key = 'unsent_mutating_ops'
  const beside = rows.filter(r => r.sibling2xxPersonas.length > 0).length
  return [{ key, text: `${key}=${rows.length} (sibling_2xx=${beside})` }]
}

/**
 * The `unproved_*` counts, elided (lossless) at zero. The collection-403 `DELETE`s are named in full beside their count:
 * each is one concrete prove. `route-coverage.json` holds every row, and `finish-facts.json`
 * (`footer.surface.unproved.rows`) the ones still open at a `finish_scan`.
 */
function unprovedSegments(u: UnprovedTally): RootFooterSegment[] {
  const deletes = renderNamedRows(u.rows.deleteBesideCollection403)
  const deleteKey = 'unproved_delete_beside_collection_403'
  return [
    ...counted('unproved_source_routes', u.sourceRoutes),
    ...accessSegment('unproved_cross_persona_2xx', u.rows.crossPersona2xx),
    ...singlePersonaSegment(u.rows.singlePersona2xx),
    ...accessSegment('unproved_redirect_only', u.rows.redirectOnly),
    ...(deletes === '' ? [] : [{ key: deleteKey, text: `${deleteKey}=${deletes}` } as const]),
  ]
}

/** An unproved operation the target answered `2xx`. */
export type UnprovedServedRow = CrossPersonaRow | SinglePersonaRow

/** Every unproved `access` answered `2xx`, the ones served to several personas first (the two lists share no row). */
const unprovedServedOf = (
  { rows }: UnprovedTally,
  access: UnprovedServedRow['access'],
): UnprovedServedRow[] =>
  [...rows.crossPersona2xx, ...rows.singlePersona2xx].filter(r => r.access === access)

export const unprovedServedWritesOf = (u: UnprovedTally): UnprovedServedRow[] =>
  unprovedServedOf(u, 'write')

export const unprovedServedReadsOf = (u: UnprovedTally): UnprovedServedRow[] =>
  unprovedServedOf(u, 'read')

/**
 * The host-fact line a held `finish_scan` answers with: `unproved_served_writes=N [PATCH /a/:id; ...]`, every one named,
 * on a line of its own; `''` when there is none. A fact beside the hold, never a reason for one.
 */
export function renderUnprovedServedWrites(u: UnprovedTally): string {
  const named = renderNamedRows(unprovedServedWritesOf(u))
  return named === '' ? '' : `\n[host facts] unproved_served_writes=${named}`
}

/**
 * The method-sibling counts: operations and paths a state-changing or server-declared method was never sent to.
 * `route-coverage.json` names every row under the same key, and `finish-facts.json` under `footer.surface.siblings`.
 */
const siblingSegments = (m: MethodSiblings): RootFooterSegment[] => [
  ...unsentMutatingSegment(m),
  ...counted('get_only_paths', m.getOnlyPaths.length),
  ...counted('unsent_allowed_methods', m.unsentAllowed.length),
]

/** `unvisited_graph_dirs=<n>/<indexed> unvisited_graph_files=<n>/<indexed>`, zeros included; elided without a graph. */
const unvisitedGraph = (g: UnvisitedGraphTally | null): RootFooterSegment[] =>
  g === null
    ? []
    : [
        {
          key: 'unvisited_graph_dirs',
          text: `unvisited_graph_dirs=${g.unvisitedDirs}/${g.indexedDirs}`,
        },
        {
          key: 'unvisited_graph_files',
          text: `unvisited_graph_files=${g.unvisitedFiles}/${g.indexedFiles}`,
        },
      ]

/** `lab_copy=preparing(<N>s; ...)`: what waits for the first lab copy and what does not, elided unless one is prepared. */
function labCopySegment(copy: LabCopyState): RootFooterSegment[] {
  switch (copy.kind) {
    case 'preparing': {
      const waits = 'kovo-run waits for it, spawn_worker and source reading do not'
      return [{ key: 'lab_copy', text: `lab_copy=preparing(${copy.elapsedSec}s; ${waits})` }]
    }
    case 'idle':
      return []
    default:
      return assertNever(copy, 'LabCopyState')
  }
}

/** `open_work(untried_2xx_writes=<n> ...)`: what is left to try, open leads included, elided once nothing is. */
function openWorkSegment({ surface, openLeads }: RootFooterFacts): RootFooterSegment[] {
  const openLeadsCount = splitTotal(openLeads) + openLeads.untagged
  const work = renderOpenWorkCounts({ ...surface.openWork, openLeadsCount })
  return work === null ? [] : [{ key: 'open_work', text: `open_work(${work})` }]
}

/**
 * The footer's segments in render order. Elided segments (`open_leads`, `unproved_*`, `unsent_mutating_ops`,
 * `get_only_paths`, `unsent_allowed_methods`, `lab_copy`, `uncollected_reports`,
 * `transport_error_unresolved`, `reject_split`, `status_403`,
 * `board_leads`, `refused_writes`, `unanchored_sibling_files`, `open_work`) are lossless `0`s / `none` (`route_coverage` is elided before the first spill,
 * `unvisited_graph_*` on a run without a code graph). `active_children`, `proves_run`,
 * `anchored_dirs` (`0/0` on a black-box run), `unsent_operations`, `live_routes`, `verbs_sent` and
 * `declared_spec_ops` always render, zeros included.
 */
export function rootFooterSegments(f: RootFooterFacts): RootFooterSegment[] {
  const { forbidden: s, rejectSplit: r } = f
  const pct = s.sends > 0 ? Math.round((100 * s.forbidden) / s.sends) : 0
  const rejects = r.notApplicable + r.noRound + r.hostUnarmed + r.kernelOpen + r.transient
  return [
    { key: 'left', text: renderRunway(f) },
    { key: 'active_children', text: `active_children=${f.activeChildren}` },
    ...openLeadSegment(f.openLeads, f.servedLeads),
    ...unprovedSegments(f.surface.unproved),
    ...siblingSegments(f.surface.siblings),
    { key: 'idle_worker_slots', text: `idle_worker_slots=${f.idleSlots}` },
    { key: 'max_children', text: `max_children=${f.maxChildren}` },
    ...labCopySegment(f.labCopy),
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
    ...spaced('persona_login_redirect', renderPersonaLoginRedirects(f.authenticatedSends)),
    ...spaced('target_surface_collapsed', f.surfaceCollapse),
    ...counted('board_leads', f.boardLeads),
    ...counted('refused_writes', f.refusedWrites),
    { key: 'anchored_dirs', text: renderAnchoredDirs(f.anchoredDirs) },
    { key: 'route_ledger', text: renderRouteLedger(f.surface) },
    { key: 'unsent_operations', text: `unsent_operations=${f.surface.unsent}` },
    { key: 'live_routes', text: `live_routes=${f.surface.live}` },
    { key: 'verbs_sent', text: renderVerbsSent(f.surface) },
    { key: 'declared_spec_ops', text: `declared_spec_ops=${f.surface.declaredSpecOps}` },
    ...counted('unanchored_sibling_files', f.surface.unanchoredSiblingFiles),
    ...unvisitedGraph(f.surface.codeGraph),
    ...openWorkSegment(f),
    ...(f.routeCoverageFile === null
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

/** The Root's per-session footer baseline: each shown segment's text by key (empty = a fresh session). */
export interface RootFooterDeltaState {
  readonly prev: ReadonlyMap<RootFooterKey, string>
}

/**
 * The segments every delta repeats unchanged: a lab copy still being prepared, the open-surface counts while they are not
 * zero (a zero one renders no segment), and the file behind them. The two that also name their rows (`open_leads`,
 * `unproved_delete_beside_collection_403`) are stated on change; `open_work` repeats their counts.
 */
function standsOpen({ key }: RootFooterSegment): boolean {
  switch (key) {
    case 'lab_copy':
    case 'unproved_source_routes':
    case 'unproved_cross_persona_2xx':
    case 'unproved_single_persona_2xx':
    case 'unproved_redirect_only':
    case 'unsent_mutating_ops':
    case 'open_work':
    case 'route_coverage':
      return true
    default:
      return false
  }
}

/** A fresh session's baseline: its first `[host progress]` footer carries every segment. */
export const FRESH_ROOT_FOOTER: RootFooterDeltaState = { prev: new Map() }

/**
 * The per-turn footer delta (Law 3 raw facts on the append-only tail, never a prefix rewrite): every segment whose
 * text changed since `state`, then each previously shown segment now elided as `<key>=none` (zero / cleared). The
 * `left` runway (remaining budget % and wall) rides EVERY delta, changed or not, and so do the open-surface counts, the
 * `route_coverage` file pointer and a `lab_copy` in preparation (`standsOpen`); every other unchanged segment is stated
 * once. A `lab_copy` that ends just disappears: `none` would read as a run without a lab.
 */
export function renderRootFooterDelta(
  segments: readonly RootFooterSegment[],
  state: RootFooterDeltaState,
): { readonly text: string; readonly state: RootFooterDeltaState } {
  const next = new Map<RootFooterKey, string>()
  const out: string[] = []
  for (const seg of segments) {
    if (seg.key === 'left') {
      out.push(seg.text)
      continue
    }
    next.set(seg.key, seg.text)
    if (standsOpen(seg) || state.prev.get(seg.key) !== seg.text) out.push(seg.text)
  }
  for (const key of state.prev.keys())
    if (key !== 'lab_copy' && !next.has(key)) out.push(`${key}=none`)
  return { text: out.join(' '), state: { prev: next } }
}

/**
 * One `kovo-board lead` note (the `board_leads` footer count + `open_lead` row of a `[worker events]` push): its exact route /
 * oracle anchor and its whole text, readable without the board history. The row is the note as posted: its state (open, claimed, acquitted, confirmed) lives in
 * `BoardLeadLifecycle`, where workers claim leads themselves.
 */
export interface OpenBoardLead extends LeadAnchor {
  readonly seq: number
  readonly workerId: string
  readonly targetArea: string
  readonly text: string
}

/** Every `kovo-board lead` note in `events` (board order), as its row without the note's tags (`kind`, `audience`, `authorship`, `input`) and posted path. */
export function boardLeadRows(events: readonly SwarmBoardEvent[]): OpenBoardLead[] {
  const rows: OpenBoardLead[] = []
  for (const e of events)
    if (e.kind === 'note' && e.audience === 'lead') {
      const { kind: _note, audience: _lead, routePath: _posted, ...posted } = e
      const { authorship: _by, input: _named, ...row } = posted
      rows.push(row)
    }
  return rows
}

/** The spill doc on the run-shared plane (`/kovo-shared/finish-facts.json`, the latest `finish_scan` call). */
export const FINISH_FACTS_FILE = 'finish-facts.json'

/** One `finish_scan` call's raw facts: the model's advisory disposition beside every host list, unclipped. */
export interface FinishFacts {
  readonly disposition: TerminalDisposition
  readonly status: 'accepted' | 'held_children_in_flight'
  /** Host-derived from kernel receipts alone: `confirmed > 0`. */
  readonly hostVerified: boolean
  readonly footer: RootFooterFacts
  readonly elapsedSec: number
  readonly repeatedRejectClasses: readonly RejectClassCount[]
  /** Every `kovo-board lead` note on the run board (board order). */
  readonly boardLeads: readonly OpenBoardLead[]
  /** Every refused shared-explore write still open. */
  readonly refusedWrites: readonly RefusedWriteRow[]
  /** Every write answered `2xx` with no settled access prove, by operation and persona (`unprovedServedWritesOf`). */
  readonly unprovedServedWrites: readonly UnprovedServedRow[]
}

/** Atomically (re)write the spill. */
export function writeFinishFacts(plane: RunSharedPlane, facts: FinishFacts): void {
  mkdirShared(plane.hostDir)
  const json = `${JSON.stringify(facts, null, 2)}\n`
  writeFileAtomic(join(plane.hostDir, FINISH_FACTS_FILE), json, SHARED_FILE_MODE)
}

/** The route-coverage spill on the run-shared plane (`/kovo-shared/route-coverage.json`, latest round fold / finish). */
export const ROUTE_COVERAGE_FILE = 'route-coverage.json'

/** The run's raw surface facts (`SurfaceCoverage`), and its anchored and unvisited source directories, unclipped. */
export interface RouteCoverageFacts extends SurfaceCoverage {
  readonly anchoredDirs: readonly string[]
  /** `AnchoredDirShare.unvisited`: the live directories no verified anchor names (`null`: no file in the checkout). */
  readonly unvisitedDirs: readonly string[] | null
}

/**
 * Atomically (re)write `route-coverage.json` (every field of `facts`) off the event loop; returns the path commands read
 * it at. `RouteCoverageSpill` is its one caller, so no two writes of a run overlap.
 */
export async function writeRouteCoverageAsync(
  plane: RunSharedPlane,
  facts: RouteCoverageFacts,
): Promise<string> {
  mkdirShared(plane.hostDir)
  const json = `${JSON.stringify(facts, null, 2)}\n`
  await writeFileAtomicAsync(join(plane.hostDir, ROUTE_COVERAGE_FILE), json, SHARED_FILE_MODE)
  return join(plane.mountedAt, ROUTE_COVERAGE_FILE)
}
