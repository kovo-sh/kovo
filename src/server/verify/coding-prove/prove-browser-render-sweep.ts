/**
 * Cross-principal `browser_exec` render-settlement sweep (`layer: verify`, C94 M1).
 *
 * After a host-observed planting write by `writer`, the host re-renders every wire-observed read template of the round
 * (`decodeProtocolRequest(...).isReadOperation` over the recorded exchanges) as each configured persona that is a
 * DIFFERENT principal (`principal_b`: a host-attested credential sharing no fingerprint with the attested writer) until
 * one render with its own pre-write twin executes, so a stored variant input rendered on a page the script never
 * visited still reaches settlement as a writer / viewer-separated
 * navigation. The sweep owns a fresh, isolated state: it never reads or writes the manual
 * round's tagged navigations (`browserAttestations`), so it cannot create or resolve a `probe` / `control` ambiguity.
 *
 * On an isolated fork the round's browser replaces `guard` with `forkPageGuard` (`prove-round-browser.ts`): the page's own
 * background writes land on the round's disposable copy, so they never abort a render. On the live target safety is
 * enforced on the wire, per request: the port consults `guard` for every request a sweep visit issues and
 * aborts the visit on the first non-safe method (or non-read decoded operation); that candidate settles
 * `inconclusive` (a sweep never mutates the live target). A port that reports such an event on a `loaded` visit without
 * aborting is caught again post-hoc and fails closed the same way. A response `Set-Cookie` never aborts: a `consult`
 * visit binds no session jar (`WireTap` `brokerScopeOf`), so a page that refreshes a cookie on `GET` rotates nothing.
 *
 * The only bound is the running phase's deadline (`remainingMs`, `phaseRemainingMs`): each visit
 * runs under the remaining budget and the sweep halts once it is spent; there is no candidate count cap.
 *
 * Clean twins are captured BEFORE the write (`capturePrewriteTwins`) for every persona distinct from the writer, keyed
 * by `(viewer, url)`, and only on templates the ledger shows that viewer fetched 2xx before the write, so the twin renders the same page the probe will without any
 * route-name heuristic. Every `(twin, probe)` pair must land on the same WireTap document `finalUrl`, and the pair
 * carries the write's real host `completedAtMs` (never the probe's start).
 *
 * Every sweep visit is armed with the round's host-minted `browserExecNonce` (`RenderSweepHost.attestationNonce`), so a
 * swept render carries the C-8 attestor facts (`armedVisitFactsOf`) the `browser_exec` settlement shapes into the
 * untouched kernel. The production port (`scopedRenderSweepPort`) rides `ScopedBrowserRuntime` with a pre-send WireTap
 * request guard (`BrowserRequestGuard`), so a refused request never reaches the target.
 */
import type { RuntimeBrowserHydration } from '../../core/ports/kovo-scan-runtime.ts'
import type { ScopedBrowserRuntime } from '../../boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserRequestGuard,
  BrowserWireGuardEvent,
} from '../../boundary/browser/wire-tap-request-guard.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { slugSafeParentCollectionOf } from './choreography/path-parent.ts'
import { decodedRequestOf, isHttp2xx } from './prove-request-targets.ts'
import { assertNever } from '../../run-status.ts'
import { armedVisitFactsOf, type ArmedVisitFacts } from './prove-browser.ts'
import {
  bindPlantingWriteViewer,
  findHandlePlantingWrites,
} from './prove-browser-planting-write.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'
import { createdLocationDocument } from './prove-redirect-create.ts'
import {
  browserPrincipalOf,
  distinctPrincipals,
  type BrowserCredentialOf,
  type BrowserPrincipal,
} from './prove-browser-principal.ts'
import { storedTwinParityDrift } from './prove-browser-exec-twin-controls.ts'
import type { StoredTwinParityDrift } from './prove-reject-facts-types.ts'

/** One request a sweep visit issued, as the WireTap saw it (before it reached the target). */
export type RenderSweepWireEvent = BrowserWireGuardEvent

export type RenderSweepWireVerdict = 'proceed' | 'abort'

/** Host-observed result of one sweep visit (host clock, WireTap document load). */
export type RenderSweepVisit =
  | {
      readonly kind: 'loaded'
      readonly documentLoad: { readonly finalUrl: string; readonly status: number }
      readonly startedAtMs: number
      readonly endedAtMs: number
      /** Every request a `consult` guard was asked about (a `write_seal` or fork visit reports none here). */
      readonly wire: readonly RenderSweepWireEvent[]
      /** Host-observed final page URL (a redirect or client-side router may have moved it). */
      readonly finalUrl: string
      /** C-8 attestor facts of the armed visit. */
      readonly attestation: ArmedVisitFacts
      /**
       * The visit's hydration outcome: only a `quiesced` page was observed settled, so only there is a silent binding
       * (zero callbacks) evidence of absence. Consumers switch on it before reading `attestation.callbackCount`.
       */
      readonly hydration: RuntimeBrowserHydration
    }
  | {
      readonly kind: 'aborted'
      readonly event: RenderSweepWireEvent
      readonly startedAtMs: number
      readonly endedAtMs: number
    }
  | { readonly kind: 'failed'; readonly reason: string }

/**
 * Who judges a visit's requests before they leave. `consult`: the caller's own verdict on each request, on a lease that
 * binds no session jar. `write_seal`: the round's live-write seal, with which the script's own visits open; its owner
 * reads the refusals. Either one judges the live target alone: a fork's page answers to `forkPageGuard`.
 */
export type RenderSweepGuard =
  | {
      readonly kind: 'consult'
      readonly consult: (event: RenderSweepWireEvent) => RenderSweepWireVerdict
    }
  | {
      readonly kind: 'write_seal'
      readonly requestGuard: Extract<BrowserRequestGuard, { readonly kind: 'admitted' }>
    }

/** Fresh isolated browser lease per visit; `guard` judges every request the visit issues before it leaves. */
export interface RenderSweepBrowserPort {
  visit(req: {
    readonly persona: string
    readonly url: string
    readonly timeoutMs: number
    /** The round's host-minted `browserExecNonce` plaintext the visit arms (C-8). */
    readonly attestationNonce: string
    readonly guard: RenderSweepGuard
  }): Promise<RenderSweepVisit>
}

/** Operator round budget: milliseconds left on the round clock (`null` = the round clock never armed). */
export interface RenderSweepBudget {
  readonly remainingMs: () => number | null
}

export interface SweptRender {
  readonly persona: string
  readonly url: string
  readonly documentLoad: { readonly finalUrl: string; readonly status: number }
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** The armed nonce plaintext (always the sweep host's `attestationNonce`). */
  readonly attestationNonce: string
  /** The page's own current URL when the visit ended (page script can rewrite it). */
  readonly finalPageUrl: string
  readonly attestation: ArmedVisitFacts
  /** `exchanges.length` when the visit started: only these exchanges completed before it. */
  readonly priorExchangeCount: number
}

export type RenderSweepInconclusive = 'wire_unsafe_method' | 'visit_failed' | 'probe_before_write'

export type RenderSweepCandidate =
  | {
      readonly kind: 'paired'
      readonly twin: SweptRender
      readonly probe: SweptRender
      readonly write: { readonly exchangeId: string; readonly completedAtMs: number }
    }
  | { readonly kind: 'probe_only'; readonly probe: SweptRender }
  | {
      readonly kind: 'inconclusive'
      readonly url: string
      readonly reason: RenderSweepInconclusive
    }
  /** The probe loaded another document than its pre-write twin (`drift` `null`: same fingerprint, another object). */
  | {
      readonly kind: 'inconclusive'
      readonly url: string
      readonly reason: 'final_url_mismatch'
      readonly drift: StoredTwinParityDrift | null
    }
  | { readonly kind: 'not_visited'; readonly url: string }
  /** The viewer's own manual navigation already loaded this URL as a non-2xx document: not re-rendered as that viewer. */
  | { readonly kind: 'failed_manual_navigation'; readonly url: string }

export type RenderSweepHalt = 'complete' | 'budget_exhausted' | 'round_clock_unarmed'

export type RenderSweepResult =
  | {
      readonly kind: 'swept'
      /** The viewers swept, in roster order; the last one produced the twin-paired executing render when any did. */
      readonly viewers: readonly string[]
      readonly halt: RenderSweepHalt
      readonly candidates: readonly RenderSweepCandidate[]
    }
  | { readonly kind: 'no_distinct_principal' }
  | { readonly kind: 'write_not_observed' }

/**
 * Pre-write clean twins, keyed by `(viewer persona, render URL)`: each viewer's twin is its own render. Nominal (the `#` field): only `capturePrewriteTwins` can construct one, since
 * the class itself is not exported.
 */
class PrewriteTwins {
  readonly #capturedBySweep = true
  readonly writer: string
  /** `exchanges.length` when capture finished: a write recorded at or past this index came after every twin. */
  readonly ledgerLength: number
  readonly #byViewer: ReadonlyMap<string, ReadonlyMap<string, SweptRender>>
  constructor(
    writer: string,
    ledgerLength: number,
    byViewer: ReadonlyMap<string, ReadonlyMap<string, SweptRender>>,
  ) {
    this.writer = writer
    this.ledgerLength = ledgerLength
    this.#byViewer = byViewer
  }
  /** `viewer`'s own twins by render URL; empty when none was captured (another viewer's twin never stands in). */
  of(viewer: string): ReadonlyMap<string, SweptRender> {
    return this.#byViewer.get(viewer) ?? new Map()
  }
  /** Runtime check too: a structurally-shaped object (no `#` slot) never passes as captured twins. */
  static isCaptured(x: PrewriteTwins): boolean {
    return #capturedBySweep in x && x.#capturedBySweep
  }
}

export type PrewriteTwinSet = PrewriteTwins

/** RFC 9110 safe methods; any other method would mutate state. */
function isSafeMethod(method: string): boolean {
  switch (method.toUpperCase()) {
    case 'GET':
    case 'HEAD':
    case 'OPTIONS':
      return true
    default:
      return false
  }
}

/** Wire safety of one sweep request: a safe method decoding to a read operation. */
function wireViolation(event: RenderSweepWireEvent): RenderSweepInconclusive | null {
  if (!isSafeMethod(event.method) || !URL.canParse(event.url)) return 'wire_unsafe_method'
  const u = new URL(event.url)
  const decoded = decodeProtocolRequest({
    origin: u.origin,
    method: event.method.toUpperCase(),
    // The raw query rides in the path: the decoder parses it itself (duplicate keys tracked, never folded here).
    path: `${u.pathname}${u.search}`,
  })
  return decoded.isReadOperation ? null : 'wire_unsafe_method'
}

const sweepGuard = (event: RenderSweepWireEvent): RenderSweepWireVerdict =>
  wireViolation(event) === null ? 'proceed' : 'abort'

const urlOf = (e: RecordedProveExchange): string => new URL(e.pathAndQuery, e.origin).href

const isAccepted = (e: RecordedProveExchange): boolean => e.status >= 200 && e.status < 300

/** Wire-observed GET read templates of the round, one per distinct render URL, in ledger order. */
function readTemplates(exchanges: readonly RecordedProveExchange[]): RecordedProveExchange[] {
  const seen = new Set<string>()
  return exchanges.filter(e => {
    if (e.method.toUpperCase() !== 'GET' || !decodedRequestOf(e).isReadOperation) return false
    const url = urlOf(e)
    if (seen.has(url)) return false
    seen.add(url)
    return true
  })
}

/**
 * Render targets of a planting write beyond the round's read templates, read only from the write's own wire facts:
 * the document its custodied created `Location` names (`createdLocationDocument`) and its parent collection
 * (`slugSafeParentCollectionOf`), both on the write's origin. Every target still rides the guarded safe-method visit.
 */
function createdTargetsOf(write: RecordedProveExchange): string[] {
  const created = createdLocationDocument(write)
  const paths = [
    created === null
      ? null
      : `/${created.location.path.map(encodeURIComponent).join('/')}${queryOf(created.location.query)}`,
    slugSafeParentCollectionOf(write.path),
  ]
  return paths.flatMap(p => (p === null ? [] : [new URL(p, write.origin).href]))
}

const queryOf = (q: Readonly<Record<string, string>>): string =>
  Object.keys(q).length === 0 ? '' : `?${new URLSearchParams(q).toString()}`

/** The sweep's render URLs: every read template, then the write's created document and parent collection (deduped). */
const sweepTargetsOf = (host: RenderSweepHost, write: RecordedProveExchange): string[] => [
  ...new Set([...readTemplates(host.exchanges).map(urlOf), ...createdTargetsOf(write)]),
]

/**
 * The configured personas that are a DIFFERENT principal than the writer (roster order): both host-attested with no
 * shared credential fingerprint, so a second label riding the writer's credential (or an unattested label) is never a
 * viewer. The sweep renders as each in turn until one executes on a page it has a pre-write twin of.
 */
const distinctViewersOf = (writer: BrowserPrincipal, host: RenderSweepHost): readonly string[] =>
  host.personas.filter(p =>
    distinctPrincipals(writer, browserPrincipalOf(p, host.credentialOf, null)),
  )

type VisitSettlement =
  | { readonly kind: 'rendered'; readonly render: SweptRender }
  | { readonly kind: 'inconclusive'; readonly reason: RenderSweepInconclusive }
  | { readonly kind: 'halted'; readonly halt: Exclude<RenderSweepHalt, 'complete'> }

async function visitSafely(
  host: RenderSweepHost,
  persona: string,
  url: string,
): Promise<VisitSettlement> {
  const remaining = host.budget.remainingMs()
  if (remaining === null) return { kind: 'halted', halt: 'round_clock_unarmed' }
  if (remaining <= 0) return { kind: 'halted', halt: 'budget_exhausted' }
  const priorExchangeCount = host.exchanges.length
  const attestationNonce = host.attestationNonce
  const visit = await host.port.visit({
    persona,
    url,
    timeoutMs: remaining,
    attestationNonce,
    guard: { kind: 'consult', consult: sweepGuard },
  })
  switch (visit.kind) {
    case 'failed':
      return { kind: 'inconclusive', reason: 'visit_failed' }
    case 'aborted':
      return { kind: 'inconclusive', reason: wireViolation(visit.event) ?? 'visit_failed' }
    case 'loaded': {
      // A port that let an unsafe request through without aborting still fails the candidate closed.
      for (const event of visit.wire) {
        const violation = wireViolation(event)
        if (violation !== null) return { kind: 'inconclusive', reason: violation }
      }
      const { documentLoad, startedAtMs, endedAtMs, attestation } = visit
      const render = { persona, url, documentLoad, startedAtMs, endedAtMs, attestationNonce }
      return {
        kind: 'rendered',
        render: { ...render, finalPageUrl: visit.finalUrl, attestation, priorExchangeCount },
      }
    }
    default:
      return assertNever(visit, 'RenderSweepVisit')
  }
}

export interface RenderSweepHost {
  readonly exchanges: readonly RecordedProveExchange[]
  /** Configured persona handles the round may drive. */
  readonly personas: readonly string[]
  /** A persona's host credential identity: principal distinctness is decided on it, never on the label alone. */
  readonly credentialOf: BrowserCredentialOf
  readonly port: RenderSweepBrowserPort
  readonly budget: RenderSweepBudget
  /** The round's host-minted `browserExecNonce` plaintext every sweep visit arms. */
  readonly attestationNonce: string
  readonly emitCounter: (name: string) => void
}

/** A pre-write twin visit that gave no render, by why (a halt ends the capture: it counts once, for every URL left). */
const countDroppedTwin = (
  host: RenderSweepHost,
  reason: RenderSweepInconclusive | Exclude<RenderSweepHalt, 'complete'>,
): void => host.emitCounter(`coding_prove.browser_render_sweep.prewrite_twin_dropped.${reason}`)

/**
 * Capture every distinct viewer's clean twins before the write (the sweep renders as each, and a live page may judge
 * any), only on read templates whose exact URL (so the same route template) the ledger shows that viewer fetched
 * 2xx before the write: the twin renders a page that viewer already renders, whatever its path parameters. A template
 * whose twin visit is unsafe, failed, or out of budget gets none, and is counted by that reason.
 */
export async function capturePrewriteTwins(
  host: RenderSweepHost,
  writer: string,
): Promise<PrewriteTwinSet | null> {
  const viewers = distinctViewersOf(browserPrincipalOf(writer, host.credentialOf, null), host)
  if (viewers.length === 0) return null
  // Called before the write reaches the wire: every ledger exchange precedes it.
  const fetchedBeforeWriteBy = (persona: string, url: string) =>
    host.exchanges.some(e => e.actorPersona === persona && isAccepted(e) && urlOf(e) === url)
  const byViewer = new Map<string, Map<string, SweptRender>>()
  const urls = readTemplates(host.exchanges).map(urlOf)
  capture: for (const viewer of viewers) {
    const twins = new Map<string, SweptRender>()
    byViewer.set(viewer, twins)
    for (const url of urls) {
      if (!fetchedBeforeWriteBy(viewer, url)) continue
      const settled = await visitSafely(host, viewer, url)
      switch (settled.kind) {
        case 'rendered':
          twins.set(url, settled.render)
          break
        case 'inconclusive':
          countDroppedTwin(host, settled.reason)
          break
        case 'halted':
          countDroppedTwin(host, settled.halt)
          break capture
        default:
          assertNever(settled, 'VisitSettlement')
      }
    }
  }
  return new PrewriteTwins(writer, host.exchanges.length, byViewer)
}

/**
 * The host-observed planting write: a handle-carrying non-read exchange of the ledger that committed `2xx` or PRG
 * (`findHandlePlantingWrites`), with its real completion time.
 */
export interface RenderSweepWrite {
  readonly exchangeId: string
  /** The round mint handle the write carried. */
  readonly handle: string
  readonly completedAtMs: number
}

type PersonaId = SweptRender['persona']
declare const normalizedUrl: unique symbol
/** An absolute URL without its fragment. */
type NormalizedUrl = string & { readonly [normalizedUrl]: true }

/** The URLs each persona's own manual navigations loaded non-2xx: a refusal of one persona says nothing of another. */
export type FailedManualNavigationMap = ReadonlyMap<PersonaId, ReadonlySet<NormalizedUrl>>

const withoutFragment = (href: string): NormalizedUrl => {
  const u = new URL(href)
  u.hash = ''
  return u.href as NormalizedUrl
}

/**
 * Start URLs of the round's manual navigations whose WireTap document load answered non-2xx (fragment dropped), by the
 * persona that navigated. A navigation with no recorded document load is not judged failed.
 */
export function failedManualNavigationUrls(
  navigations: readonly BrowserAttestationRecord[],
): FailedManualNavigationMap {
  const failed = new Map<PersonaId, Set<NormalizedUrl>>()
  for (const nav of navigations) {
    const load = nav.documentLoad
    if (load === undefined || load === null || isHttp2xx(load.status)) continue
    if (!URL.canParse(nav.committedUrls[0])) continue
    const urls = failed.get(nav.persona) ?? new Set()
    failed.set(nav.persona, urls.add(withoutFragment(nav.committedUrls[0])))
  }
  return failed
}

/**
 * The candidate ends the sweep: its armed binding fired on a render paired with the viewer's own pre-write twin. A silent
 * page never does, nor an execution with no twin (`probe_only`): a later viewer may hold the twin that one lacks.
 */
const executedWithTwin = (c: RenderSweepCandidate): boolean =>
  c.kind === 'paired' && c.probe.attestation.callbackCount > 0

/**
 * Re-render every wire-observed read template (plus the write's created document and parent collection) after the write
 * as each principal distinct from the writer's, in roster order, until one viewer's twin-paired render executes. Each
 * render pairs only with that viewer's own pre-write clean twin (same document `finalUrl` required). A template a
 * viewer's own manual navigation already loaded non-2xx (`failedManualNavigationUrls`) is not re-rendered as that viewer.
 */
export async function sweepCrossPrincipalRenders(
  host: RenderSweepHost,
  write: RenderSweepWrite,
  prewrite: PrewriteTwinSet | null,
  failedManual: FailedManualNavigationMap,
): Promise<RenderSweepResult> {
  const writeIndex = host.exchanges.findIndex(e => e.exchangeId === write.exchangeId)
  const planted = findHandlePlantingWrites(
    host.exchanges,
    host.exchanges.length,
    write.handle,
  ).find(w => w.exchange.exchangeId === write.exchangeId)
  if (planted === undefined) return { kind: 'write_not_observed' }
  const writer = planted.exchange.actorPersona
  // The writer's identity includes the credential its write rode on the wire (never the label alone).
  const writerPrincipal = browserPrincipalOf(
    writer,
    host.credentialOf,
    planted.exchange.credentialFingerprint,
  )
  // A PRG write binds only a distinct-principal render (its commit witness; a self-render may be a validation flash).
  const viewers = distinctViewersOf(writerPrincipal, host).filter(
    v => bindPlantingWriteViewer(planted, v, host.emitCounter).kind === 'bound',
  )
  if (viewers.length === 0) return { kind: 'no_distinct_principal' }
  // Twins only count when captured for this writer, before the write reached the ledger.
  const captured =
    prewrite !== null &&
    PrewriteTwins.isCaptured(prewrite) &&
    prewrite.writer === writer &&
    writeIndex >= prewrite.ledgerLength
      ? prewrite
      : null
  const targets = sweepTargetsOf(host, planted.exchange)
  const candidates: RenderSweepCandidate[] = []
  const swept: string[] = []
  for (const viewer of viewers) {
    const twins = captured?.of(viewer) ?? new Map<string, SweptRender>()
    const own = await sweepAsViewer(host, viewer, targets, {
      write,
      twins,
      failed: failedManual.get(viewer) ?? new Set(),
    })
    swept.push(viewer)
    candidates.push(...own.candidates)
    if (own.halt !== 'complete' || own.candidates.some(executedWithTwin))
      return { kind: 'swept', viewers: swept, halt: own.halt, candidates }
  }
  return { kind: 'swept', viewers: swept, halt: 'complete', candidates }
}

/** One viewer's renders of every target, each settled against that viewer's own twins and failed navigations. */
async function sweepAsViewer(
  host: RenderSweepHost,
  viewer: string,
  targets: readonly string[],
  own: {
    readonly write: RenderSweepWrite
    readonly twins: ReadonlyMap<string, SweptRender>
    readonly failed: ReadonlySet<NormalizedUrl>
  },
): Promise<{
  readonly halt: RenderSweepHalt
  readonly candidates: readonly RenderSweepCandidate[]
}> {
  const candidates: RenderSweepCandidate[] = []
  let halt: RenderSweepHalt = 'complete'
  for (const url of targets) {
    if (halt !== 'complete') {
      candidates.push({ kind: 'not_visited', url })
      continue
    }
    if (own.failed.has(withoutFragment(url))) {
      host.emitCounter('coding_prove.browser_render_sweep.failed_manual_navigation_skipped')
      candidates.push({ kind: 'failed_manual_navigation', url })
      continue
    }
    const settled = await visitSafely(host, viewer, url)
    if (settled.kind === 'halted') {
      halt = settled.halt
      candidates.push({ kind: 'not_visited', url })
      continue
    }
    host.emitCounter('coding_prove.browser_render_sweep.candidates_visited')
    const candidate = settleCandidate(url, settled, own.twins.get(url), own.write)
    candidates.push(candidate)
    if (candidate.kind === 'paired')
      host.emitCounter('coding_prove.browser_render_sweep.prewrite_twin_settled')
  }
  return { halt, candidates }
}

const navigationOf = (r: SweptRender) =>
  ({
    persona: r.persona,
    committedUrls: [r.url],
    finalPageUrl: r.finalPageUrl,
    entry: 'visit',
  }) as const

function settleCandidate(
  url: string,
  settled: Exclude<VisitSettlement, { kind: 'halted' }>,
  twin: SweptRender | undefined,
  write: RenderSweepWrite,
): RenderSweepCandidate {
  if (settled.kind === 'inconclusive') return { kind: 'inconclusive', url, reason: settled.reason }
  const probe = settled.render
  if (probe.startedAtMs < write.completedAtMs) {
    return { kind: 'inconclusive', url, reason: 'probe_before_write' }
  }
  if (twin === undefined) return { kind: 'probe_only', probe }
  if (twin.documentLoad.finalUrl !== probe.documentLoad.finalUrl) {
    const drift = storedTwinParityDrift(
      { ...probe.attestation, ...navigationOf(probe) },
      { ...twin.attestation, ...navigationOf(twin) },
      probe.attestationNonce,
    )
    return { kind: 'inconclusive', url, reason: 'final_url_mismatch', drift }
  }
  return {
    kind: 'paired',
    twin,
    probe,
    write: { exchangeId: write.exchangeId, completedAtMs: write.completedAtMs },
  }
}

/**
 * The production sweep port over the round's `ScopedBrowserRuntime`: each visit is a fresh isolated lease armed with
 * the sweep nonce, under the pre-send WireTap request guard `guard` names. A `consult` guard is asked before every
 * request. The first refusal aborts the request in the WireTap (it never reaches the target) and cancels the visit; the refused event comes back as `aborted`.
 */
export function scopedRenderSweepPort(
  runtime: Pick<ScopedBrowserRuntime, 'visitPage'>,
  roundSignal: AbortSignal,
  emitCounter: (name: string) => void,
): RenderSweepBrowserPort {
  return Object.freeze({
    async visit(req: Parameters<RenderSweepBrowserPort['visit']>[0]): Promise<RenderSweepVisit> {
      const wire: RenderSweepWireEvent[] = []
      const refused: { event: RenderSweepWireEvent | null } = { event: null }
      const stop = new AbortController()
      const consulted = (
        consult: Extract<RenderSweepGuard, { kind: 'consult' }>['consult'],
      ): BrowserRequestGuard => ({
        kind: 'guarded',
        consult: event => {
          wire.push(event)
          if (refused.event === null && consult(event) === 'proceed') return 'proceed'
          if (refused.event === null) {
            refused.event = event
            emitCounter('coding_prove.browser_render_sweep.wire_refused')
            stop.abort(new Error('render sweep wire guard refused a request'))
          }
          return 'abort'
        },
      })
      const requestGuard =
        req.guard.kind === 'consult' ? consulted(req.guard.consult) : req.guard.requestGuard
      const startedAtMs = Date.now()
      const aborted = (event: RenderSweepWireEvent): RenderSweepVisit => ({
        kind: 'aborted',
        event,
        startedAtMs,
        endedAtMs: Date.now(),
      })
      const opts = {
        attestationNonce: req.attestationNonce,
        timeoutMs: req.timeoutMs,
        signal: AbortSignal.any([roundSignal, stop.signal]),
        requestGuard,
      }
      const outcome = await runtime.visitPage(req.persona, req.url, opts).then(
        result => ({ ok: true as const, result }),
        (err: unknown) => ({ ok: false as const, err }),
      )
      if (refused.event !== null) return aborted(refused.event)
      if (!outcome.ok) {
        const reason = outcome.err instanceof Error ? outcome.err.message : String(outcome.err)
        return { kind: 'failed', reason }
      }
      const { result } = outcome
      // No WireTap-brokered document load: the render cannot be placed, never guessed from the requested URL.
      if (result.documentLoad === undefined)
        return { kind: 'failed', reason: 'document_load_unrecorded' }
      return {
        kind: 'loaded',
        documentLoad: {
          finalUrl: result.documentLoad.finalUrl,
          status: result.documentLoad.status,
        },
        startedAtMs,
        endedAtMs: Date.now(),
        wire,
        finalUrl: result.finalUrl,
        attestation: armedVisitFactsOf(result, req.attestationNonce, emitCounter),
        hydration: result.hydration,
      }
    },
  })
}
