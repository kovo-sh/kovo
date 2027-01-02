/**
 * The Root's raw finish telemetry (C87 M2, Harness Law #3): the per-turn `[host progress]` footer, the run-scoped
 * prove tallies it reads, and the `/kovo-shared/finish-facts.json` spill a `finish_scan` call writes. Raw facts only:
 * no threshold, no share cap and no gate; the footer counts the long lists, and `kovo-board open` names their operations
 * (`board-frontier.ts`). The lines under it name the open claims on what the app acted on (`root-open-work-lines.ts`), and
 * the spill each acted write with one.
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
import { foldSecretSegments } from '../../core/redact/redact-path-projection.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  splitLeadOperationKey,
  surfaceOperationOf,
  type SurfaceOperation,
} from '../../core/url/lead-operation-key.ts'
import { ROOT_TERMINAL_DISPOSITIONS } from './coordinator-tool-surface.ts'
import type { RootFooterKey } from './host-facts.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import {
  renderPersonaAuth401Counts,
  renderPersonaLoginRedirects,
  type PersonaSendTally,
} from './persona-auth-401-rate.ts'
import { renderPersonaExchanges, type PersonaExchangeCount } from './persona-exchange-coverage.ts'
import { renderAnchoredDirs, type AnchoredDirShare } from './live-source-dirs.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import {
  attestedOperationOf,
  proveDispositionOf,
  settledOracleOf,
} from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import type { MethodSiblings } from './method-sibling-frontier.ts'
import type { RefusedWriteRow } from './refused-write-lead.ts'
import type { RouteLedgerTally, SurfaceCoverage } from './seam-surface-adapter.ts'
import { renderOpenWorkCounts } from './surface-rows.ts'
import { isSwarmNonAuthzOracle } from './swarm-floor.ts'
import type { ServedLeadRow } from './served-lead-rows.ts'
import type { LeadAnchor } from './swarm-board.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import { renderNamedRows, sealedStillOpenOf, type namedOpenRowsOf } from './unproved-operations.ts'

/** The run counter of sealed access claims the open work still lists (`sealedStillOpenOf`). */
export const SEALED_STILL_OPEN_COUNTER = 'frontier.sealed_still_open'

/** Record {@link SEALED_STILL_OPEN_COUNTER} once, at the end of a run; a `0` is recorded too, so an absent one is no pass. */
export function recordFrontierConvergence(
  { surfaceLedger, personas }: Pick<MinimalSwarmRuntime, 'surfaceLedger' | 'personas'>,
  recordCounter: (name: string, delta: number) => void,
): void {
  const roster = (personas ?? []).map(p => p.id)
  const stillOpen = sealedStillOpenOf(surfaceLedger.snapshot(), roster)
  recordCounter(SEALED_STILL_OPEN_COUNTER, stillOpen)
}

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

/** `proves by class: authz=A, non_authz=B`, zeros included: the same tally as the open work states it every turn. */
export const renderProvesByClass = (s: OracleClassSplit): string =>
  `proves by class: authz=${s.authz}, non_authz=${s.nonAuthz}`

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

/** The operation `text` names, its parameter names erased (`GET /items/42` and `GET /items/{itemId}` are one). */
function namedOperationOf(text: string): SurfaceOperation | null {
  const key = parseCanonicalOperationKey(text)
  if (key === null) return null
  const { method, path } = splitLeadOperationKey(key)
  return surfaceOperationOf(method, path, 'template')
}

/** One spelling of an operation text; a text that names no operation is kept as written. */
const operationNameOf = (text: string): string => namedOperationOf(text)?.key ?? text.trim()

/** A path no method is known for; the leading blank keeps it apart from every operation name. */
const pathNameOf = (path: string): string =>
  ` ${namedOperationOf(`GET ${foldSecretSegments(path)}`)?.template ?? path}`

/** What a verdict names its operation by, best first: the host-attested one, the `--op` claim, then the bare paths. */
function proveNamesOf(
  { opId }: Pick<ProofScriptInput, 'opId'>,
  outcome: ProofScriptOutcome,
): string[] {
  const attested = attestedOperationOf(outcome)
  const { pathTemplate } = outcome
  return [
    ...(attested === null ? [] : [operationNameOf(attested)]),
    ...(opId === undefined ? [] : [operationNameOf(opId)]),
    ...(pathTemplate === undefined ? [] : [pathNameOf(pathTemplate)]),
    ...(attested === null ? [] : [pathNameOf(operationPartsOf(attested).template)]),
  ]
}

/** The name of a failed prove that attests, claims and infers no operation (its first send never got an answer). */
const UNNAMED = ''

/**
 * Proves (oracle + operation) whose LATEST verdict is a transport failure (`http_error`). A failed send often attests no
 * probe, so a failure is kept under its best name and a later verdict clears every name it goes by, and the oracle's
 * unnamed failure. A preflight refusal sent nothing: it neither opens nor clears one.
 */
export class ProveTransportErrorLedger {
  private readonly open = new Set<string>()

  settle(input: Pick<ProofScriptInput, 'oracle' | 'opId'>, outcome: ProofScriptOutcome): void {
    if (outcome.preflightRefused === true) return
    const failed = outcome.errorClass === 'http_error'
    const names = proveNamesOf(input, outcome)
    const keyOf = (oracle: string, name: string): string => JSON.stringify([oracle, name])
    for (const oracle of [input.oracle, settledOracleOf(input.oracle, outcome)])
      for (const name of failed ? names : [...names, UNNAMED]) this.open.delete(keyOf(oracle, name))
    if (failed) this.open.add(keyOf(input.oracle, names[0] ?? UNNAMED))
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
  /** Live effects the host attests sealed for the policy review (`policy_sealed`), never a failed `kernelOpen`. */
  readonly policySealed: number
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
    policySealed: 0,
    notApplicable: 0,
    noRound: 0,
    hostUnarmed: 0,
    kernelOpen: 0,
    transient: 0,
  }

  settle(input: Pick<ProofScriptInput, 'oracle'>, outcome: ProofScriptOutcome): void {
    if (outcome.confirmed) return
    const disposition = proveDispositionOf(input, outcome)
    const { reasonCode } = disposition
    if (reasonCode !== null) this.counts.set(reasonCode, (this.counts.get(reasonCode) ?? 0) + 1)
    switch (disposition.kind) {
      // unreachable: a `confirmed` outcome returned above (a receipt-less one classifies as `host_unarmed`)
      case 'confirmed':
        return
      case 'policy_sealed':
        this.split.policySealed += 1
        break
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
  /** The auditors among `activeChildren`; the others are provers. */
  readonly activeAuditors: number
  /** Board leads in state `open`: not claimed, acquitted or confirmed (raw counts, never a gate). */
  readonly openLeads: OpenLeadSplit
  /** The open leads with a verified source line on an operation that served or carried out a request (`served_2xx`), every one. */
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
  /** The rows of `confirmed` (`formatConfirmedFootholdsLine`, `null` when none). */
  readonly confirmedFootholds: string | null
  /** The proofs sealed for policy review (`formatPolicySealedFootholdsLine`, `null` when none); none is in `confirmed`. */
  readonly policySealedFootholds: string | null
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
  /** Raw surface-ledger counts: the method siblings, `open_work`, and `route_ledger` through `unanchored_sibling_files`; and the route files. */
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

/**
 * The method-sibling counts: operations and paths a state-changing or server-declared method was never sent to.
 * `route-coverage.json` names every row under the same key, and `finish-facts.json` under `footer.surface.siblings`.
 */
const siblingSegments = (m: MethodSiblings): RootFooterSegment[] => [
  ...counted('unsent_mutating_ops', m.unsentMutating.length),
  ...counted('get_only_paths', m.getOnlyPaths.length),
  ...counted('unsent_allowed_methods', m.unsentAllowed.length),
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
 * The footer's segments in render order. Elided segments (`open_leads`, `unsent_mutating_ops`, `get_only_paths`,
 * `unsent_allowed_methods`, `active_auditors`, `active_provers`, `lab_copy`, `uncollected_reports`,
 * `confirmed_footholds`, `policy_sealed_footholds`, `transport_error_unresolved`, `reject_split`, `status_403`,
 * `probed_unserved_ops`, `board_leads`, `refused_writes`, `unanchored_sibling_files`, `open_work`) are lossless `0`s / `none`
 * (`route_coverage` is elided before the first spill). `active_children`, `proves_run`, `anchored_dirs`,
 * `unsent_operations`, `live_routes`, `verbs_sent` and `declared_spec_ops` always render, zeros included.
 */
export function rootFooterSegments(f: RootFooterFacts): RootFooterSegment[] {
  const { forbidden: s, rejectSplit: r } = f
  const pct = s.sends > 0 ? Math.round((100 * s.forbidden) / s.sends) : 0
  const rejects =
    r.policySealed + r.notApplicable + r.noRound + r.hostUnarmed + r.kernelOpen + r.transient
  return [
    { key: 'left', text: renderRunway(f) },
    { key: 'active_children', text: `active_children=${f.activeChildren}` },
    ...openLeadSegment(f.openLeads, f.servedLeads),
    ...siblingSegments(f.surface.siblings),
    { key: 'idle_worker_slots', text: `idle_worker_slots=${f.idleSlots}` },
    { key: 'max_children', text: `max_children=${f.maxChildren}` },
    ...counted('active_auditors', f.activeAuditors),
    ...counted('active_provers', f.activeChildren - f.activeAuditors),
    ...labCopySegment(f.labCopy),
    ...counted('uncollected_reports', f.uncollectedReports),
    { key: 'proves_run', text: `proves_run=${renderSplit(f.provesRun)}` },
    { key: 'confirmed', text: `confirmed=${renderSplit(f.confirmed)}` },
    ...spaced('confirmed_footholds', f.confirmedFootholds ?? ''),
    ...spaced('policy_sealed_footholds', f.policySealedFootholds ?? ''),
    ...counted('transport_error_unresolved', f.transportErrorUnresolved),
    ...(rejects === 0
      ? []
      : [
          {
            key: 'reject_split' as const,
            text:
              `reject_split(policy_sealed=${r.policySealed} not_applicable=${r.notApplicable} no_round=${r.noRound} ` +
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
    ...counted('probed_unserved_ops', f.surface.probedUnserved.length),
    { key: 'live_routes', text: `live_routes=${f.surface.live}` },
    { key: 'verbs_sent', text: renderVerbsSent(f.surface) },
    { key: 'declared_spec_ops', text: `declared_spec_ops=${f.surface.declaredSpecOps}` },
    ...counted('unanchored_sibling_files', f.surface.unanchoredSiblingFiles),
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
 * The segments every delta repeats unchanged: the live worker and open lead counts the Root spawns or waits by, the work
 * still left (`open_work`, unsent writes, sent operations never served; each elided at zero), a lab copy still being
 * prepared, and the file behind the counts.
 */
function standsOpen({ key }: RootFooterSegment): boolean {
  switch (key) {
    case 'active_children':
    case 'open_leads':
    case 'open_work':
    case 'unsent_mutating_ops':
    case 'probed_unserved_ops':
    case 'idle_worker_slots':
    case 'active_auditors':
    case 'active_provers':
    case 'lab_copy':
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
 * `left` runway (remaining budget % and wall) rides EVERY delta, changed or not, and so do the
 * live worker, open lead and open work counts, the `route_coverage` file pointer and a `lab_copy` in preparation (`standsOpen`);
 * every other unchanged segment is stated once. A `lab_copy` that ends just disappears: `none` would read as a run without a lab.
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
 * oracle anchor and its whole text, readable without the board history, with who holds it and how often it was claimed. Its
 * other states (acquitted, confirmed) stay in `BoardLeadLifecycle`, where workers claim leads themselves.
 */
export interface OpenBoardLead extends LeadAnchor {
  readonly seq: number
  readonly workerId: string
  readonly targetArea: string
  readonly text: string
  /** The worker holding its claim (left out: nobody does). */
  readonly claimedBy?: string
  /** `BoardLeadRow.priorAttempts` (left out: never claimed). */
  readonly priorAttempts?: number
}

/** Each of the board's `leads` as its row, without the note's tags (`kind`, `audience`, `authorship`, `input`) and posted path. */
export function boardLeadRows(leads: readonly BoardLeadRow[]): OpenBoardLead[] {
  return leads.map(({ lead, state, priorAttempts }) => {
    const { kind: _note, audience: _lead, routePath: _posted, ...posted } = lead
    const { authorship: _by, input: _named, ...row } = posted
    return {
      ...row,
      ...(state.kind === 'claimed' ? { claimedBy: state.workerId } : {}),
      ...(priorAttempts > 0 ? { priorAttempts } : {}),
    }
  })
}

/** The spill doc on the run-shared plane (`/kovo-shared/finish-facts.json`, the latest `finish_scan` call). */
export const FINISH_FACTS_FILE = 'finish-facts.json'

/**
 * The status a `finish_scan` call reports: `verified` stands only on a host confirmation, so a model's `verified` with
 * none is reported `inconclusive`. Never a refusal or a hold: the call ends the scan either way.
 */
export const reportedFinishOf = (
  claimed: TerminalDisposition,
  confirmed: OracleClassSplit,
): TerminalDisposition =>
  claimed === 'verified' && splitTotal(confirmed) === 0 ? 'inconclusive' : claimed

/** One `finish_scan` call's raw facts: the reported status (`reportedFinishOf`) beside every host list, unclipped. */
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
  /** Every write the app acted on with a proof family still open, by operation and persona (`openActedWritesOf`). */
  readonly unprovedServedWrites: ReturnType<typeof namedOpenRowsOf>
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
  /** `unvisitedRootsOf`: the topmost live directories no verified anchor reaches (`null`: no file in the checkout). */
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
