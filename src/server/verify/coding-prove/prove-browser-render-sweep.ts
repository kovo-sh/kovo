/**
 * Cross-principal `browser_exec` render-settlement sweep (`layer: verify`, C94 M1).
 *
 * After a host-observed planting write by `writer`, the host re-renders the run's pages (`runRenderTargetsOf`: where the
 * write was traced to land, the round's reads, then the viewer's other HTML pages) as each configured persona that is a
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
 * So the order decides what a deadline cuts: pages the run merely loaded come after every viewer's likely pages, for the
 * twins and the sweep alike. The twins share the script's clock with the write they wait for, so they stop early enough
 * to leave it room (`twinVisitRoomOf`); the sweep after the write runs on the settlement phase's own clock.
 *
 * Clean twins are captured BEFORE the write (`capturePrewriteTwins`) for every persona distinct from the writer, keyed
 * by `(viewer, url)`, and only on pages the run shows that viewer fetched 2xx before the write (traced and round pages
 * first), so the twin renders the same page the probe will without any route-name heuristic. Every `(twin, probe)` pair must land on the same WireTap document `finalUrl`, and the pair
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
import type { HostFactLog } from '../../host-fact-log.ts'
import {
  runRenderTargetsOf,
  unreadSweptPagesOf,
  type RunRenderPlan,
} from './prove-run-render-targets.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { assertNever } from '../../run-status.ts'
import { PAUSED_PAGE_WRITE_CAPTURE_MS } from '../../core/budgets/run-safety-budgets-witness.ts'
import { armedVisitFactsOf, type ArmedVisitFacts } from './prove-browser.ts'
import {
  bindPlantingWriteViewer,
  findHandlePlantingWrites,
} from './prove-browser-planting-write.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'
import {
  browserPrincipalOf,
  distinctPrincipals,
  type BrowserCredentialOf,
  type BrowserPrincipal,
} from './prove-browser-principal.ts'
import { storedTwinParityDrift } from './prove-browser-exec-twin-controls.ts'
import { unservedSilentPage } from './prove-browser-exec-unserved-document.ts'
import type { StoredTwinParityDrift } from './prove-reject-facts-types.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import type { DeclaredPersonaPrivilege } from './prove-persona-privilege.ts'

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
  /** The viewer held a twin, but the page under test answered no `2xx` and stayed silent: no pair to judge. */
  | { readonly kind: 'probe_unserved'; readonly probe: SweptRender }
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
  /** Never opened: the deadline ended the sweep first. */
  | { readonly kind: 'not_visited'; readonly url: string }
  /** Never opened: a GET of it ended a session, so a visit would sign the viewer out. */
  | { readonly kind: 'session_end'; readonly url: string }
  /** The viewer's own manual navigation already loaded this URL as a non-2xx document: not re-rendered as that viewer. */
  | { readonly kind: 'failed_manual_navigation'; readonly url: string }

export type RenderSweepHalt = 'complete' | 'budget_exhausted' | 'round_clock_unarmed'

export type RenderSweepResult =
  | {
      readonly kind: 'swept'
      /** The viewers the sweep reached a page as, in the order it first did. */
      readonly viewers: readonly string[]
      readonly halt: RenderSweepHalt
      /** Every page settled, left out or cut by the deadline; the ones a twin-paired execution made moot are only `unread`. */
      readonly candidates: readonly RenderSweepCandidate[]
      /** Pages the sweep did not read whole without the nonce (`unreadSweptPagesOf`): while any is left, nothing is `absent`. */
      readonly unread: readonly string[]
    }
  | { readonly kind: 'no_distinct_principal' }
  | { readonly kind: 'write_not_observed' }

/**
 * Which of two pre-write renders of one URL speaks for it: one whose binding call was accepted, whichever came first; else
 * the later one, unless it is silent and only the earlier was served its own page (the round has since deleted it). A
 * refused call of the earlier one (an old round's payload the round has since replaced) says nothing of the later page.
 */
function telling(earlier: SweptRender, later: SweptRender): SweptRender {
  const accepted = (r: SweptRender) => r.attestation.callbackCount > 0
  const refused = (r: SweptRender) => r.attestation.rejectedAttempts > 0
  const served = ({ url, documentLoad }: SweptRender) =>
    isHttp2xx(documentLoad.status) &&
    withoutFragment(documentLoad.finalUrl) === withoutFragment(url)
  const fired = [later, earlier].find(accepted)
  if (fired !== undefined) return fired
  return !refused(later) && served(earlier) && !served(later) ? earlier : later
}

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
  readonly #standIns: ReadonlyMap<string, readonly SweptRender[]>
  constructor(
    writer: string,
    ledgerLength: number,
    byViewer: ReadonlyMap<string, ReadonlyMap<string, SweptRender>>,
    standIns: ReadonlyMap<string, readonly SweptRender[]>,
  ) {
    this.writer = writer
    this.ledgerLength = ledgerLength
    this.#byViewer = byViewer
    this.#standIns = standIns
  }
  /** `viewer`'s own twins by render URL; empty when none was captured (another viewer's twin never stands in). */
  of(viewer: string): ReadonlyMap<string, SweptRender> {
    return this.#byViewer.get(viewer) ?? new Map()
  }
  /** `viewer`'s twins that may stand in for another record of their page template (`RunRenderPlan.standInUrls`). */
  standInsOf(viewer: string): readonly SweptRender[] {
    return this.#standIns.get(viewer) ?? []
  }
  /**
   * This capture merged over an `earlier` one of the same writer and nonce, by viewer and URL ({@link telling}). A write
   * must still follow this later capture; another writer's capture rendered for other viewers, so it is dropped.
   */
  over(earlier: PrewriteTwins): PrewriteTwins {
    if (earlier.writer !== this.writer) return this
    const byViewer = new Map<string, ReadonlyMap<string, SweptRender>>()
    const standIns = new Map<string, readonly SweptRender[]>()
    for (const viewer of new Set([...earlier.#byViewer.keys(), ...this.#byViewer.keys()])) {
      const renders = new Map(earlier.of(viewer))
      for (const [url, later] of this.of(viewer)) {
        const first = renders.get(url)
        renders.set(url, first === undefined ? later : telling(first, later))
      }
      const likely = [...earlier.standInsOf(viewer), ...this.standInsOf(viewer)].map(r => r.url)
      byViewer.set(viewer, renders)
      standIns.set(
        viewer,
        [...new Set(likely)].flatMap(url => renders.get(url) ?? []),
      )
    }
    return new PrewriteTwins(this.writer, this.ledgerLength, byViewer, standIns)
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

const isAnonymous = (persona: string): boolean => canonicalPersonaId(persona) === ANONYMOUS_PERSONA

/**
 * The roster's viewers that are not the writer (roster order): a persona host-attested as a DIFFERENT principal (no
 * shared credential fingerprint, so a second label riding the writer's credential, or an unattested label, is never a
 * viewer), and the credential-free visitor, only for an attested writer of declared low privilege. A credential-free
 * anonymous write has every host-attested signed-in persona as a viewer, never the visitor (they may be one person). The sweep renders as each until one executes on a page it has a twin of.
 */
const distinctViewersOf = (
  writer: { readonly persona: string; readonly principal: BrowserPrincipal },
  host: RenderSweepHost,
): readonly string[] => {
  const anonymousWriter = isAnonymous(writer.persona)
  const attested = writer.principal.kind === 'attested'
  return host.personas.filter(p => {
    if (isAnonymous(p))
      return !anonymousWriter && attested && host.declaredPrivilegeOf(writer.persona) === 'low'
    const viewer = browserPrincipalOf(p, host.credentialOf, null)
    return anonymousWriter && !attested
      ? viewer.kind === 'attested'
      : distinctPrincipals(writer.principal, viewer)
  })
}

export type VisitSettlement =
  | { readonly kind: 'rendered'; readonly render: SweptRender }
  | { readonly kind: 'inconclusive'; readonly reason: RenderSweepInconclusive }
  | { readonly kind: 'halted'; readonly halt: Exclude<RenderSweepHalt, 'complete'> }

/** One guarded render of `url` as `persona`, with the sweep's nonce armed: a request that is no read ends the visit. */
export async function visitSafely(
  host: RenderSweepHost,
  persona: string,
  url: string,
  /** The most of the remaining clock this visit may take. */
  roomMs: number = Number.POSITIVE_INFINITY,
): Promise<VisitSettlement> {
  const remaining = host.budget.remainingMs()
  if (remaining === null) return { kind: 'halted', halt: 'round_clock_unarmed' }
  if (remaining <= 0) return { kind: 'halted', halt: 'budget_exhausted' }
  const priorExchangeCount = host.exchanges.length
  const attestationNonce = host.attestationNonce
  const visit = await host.port.visit({
    persona,
    url,
    timeoutMs: Math.min(remaining, roomMs),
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
  /** The run's fact log, whose pages widen the targets; `undefined` = unbound evidence: the round's own pages alone. */
  readonly log: HostFactLog | undefined
  readonly exchanges: readonly RecordedProveExchange[]
  /** Persona handles the round may drive: the configured ones, and the anonymous alias when a visitor may view. */
  readonly personas: readonly string[]
  /** A persona's host credential identity: principal distinctness is decided on it, never on the label alone. */
  readonly credentialOf: BrowserCredentialOf
  /** A persona's declared privilege tier: the credential-free visitor views only a `low` writer's input. */
  readonly declaredPrivilegeOf: (persona: string) => DeclaredPersonaPrivilege
  readonly port: RenderSweepBrowserPort
  readonly budget: RenderSweepBudget
  /** The round's host-minted `browserExecNonce` plaintext every sweep visit arms. */
  readonly attestationNonce: string
  readonly emitCounter: (name: string) => void
}

/** A pre-write twin visit that gave no render, by why (a halt ends the capture: it counts once, for every URL left). */
const countDroppedTwin = (
  host: RenderSweepHost,
  reason: RenderSweepInconclusive | Exclude<RenderSweepHalt, 'complete'> | 'left_to_write',
): void => host.emitCounter(`coding_prove.browser_render_sweep.prewrite_twin_dropped.${reason}`)

/** What a pre-write capture has taken of its budget so far, read on that budget. */
interface TwinCaptureSpend {
  /** Budget left when the capture began. */
  readonly startedWithMs: number
  /** The longest visit whose page settled: what one more page may cost. */
  readonly longestSettledMs: number
  /** Time taken by visits that gave no settled page: a page that hangs, or a visit that failed. */
  readonly unsettledMs: number
  /** A visit took all the time it was given without a settled page. */
  readonly clockRanOut: boolean
}

/**
 * What holds the write while its twins render. `script_hop`: a hop of the script, whose budget is the round's own and must
 * still pay for the write. `paused_page_write`: a page's own write, whose budget is already the capture's alone; the paused
 * page keeps its browser slot, so a visit may have to wait for another one and gets all that is left.
 */
export type TwinCaptureKind = 'script_hop' | 'paused_page_write'

/** Longest that pages which never settle may hold the write, together. */
function hangAllowanceMs(kind: TwinCaptureKind, startedWithMs: number): number {
  switch (kind) {
    case 'script_hop':
      return Math.min(PAUSED_PAGE_WRITE_CAPTURE_MS, startedWithMs / 2)
    case 'paused_page_write':
      return startedWithMs
    default:
      return assertNever(kind, 'TwinCaptureKind')
  }
}

/**
 * How much of `remainingMs` the next twin visit may take; `0` leaves the rest to the write. No visit may take more than
 * `hangRoomMs`, its share of the {@link hangAllowanceMs} earlier hung pages left. A page the run merely loaded is unlikely
 * to show the write, so it gets a twin only while the capture has taken less of the budget than it leaves. A likely page
 * is skipped once the pages before it show there is no room for its visit and as much again for the write.
 */
function twinVisitRoomOf(
  likely: boolean,
  remainingMs: number,
  hangRoomMs: number,
  spend: TwinCaptureSpend,
): number {
  if (likely)
    return remainingMs < 2 * spend.longestSettledMs ? 0 : Math.min(remainingMs, hangRoomMs)
  if (spend.clockRanOut) return 0
  const spentMs = spend.startedWithMs - remainingMs
  return Math.max(0, Math.min(hangRoomMs, (remainingMs - spentMs) / 2))
}

/**
 * Capture every distinct viewer's clean twins before the write (the sweep renders as each, and a live page may judge
 * any), only on pages whose exact URL the run shows that viewer fetched 2xx before the write
 * (`RunRenderPlan.twinUrls`): the twin renders a page that viewer already renders, whatever its path parameters. A page
 * whose twin visit is unsafe, failed, or out of budget gets none, and is counted by that reason (`left_to_write`: the
 * rest of the clock is the write's, `twinVisitRoomOf`).
 */
export async function capturePrewriteTwins(
  host: RenderSweepHost,
  writer: string,
  /** Canonical operation of the write about to leave. */
  operationKey: string,
  kind: TwinCaptureKind = 'script_hop',
): Promise<PrewriteTwinSet | null> {
  const principal = browserPrincipalOf(writer, host.credentialOf, null)
  const viewers = distinctViewersOf({ persona: writer, principal }, host)
  if (viewers.length === 0) return null
  // Called before the write reaches the wire: every exchange of the round and the run precedes it.
  const write = { kind: 'sending', operationKey } as const
  const own = viewers.map(viewer => {
    const plan = runRenderTargetsOf({ log: host.log, round: host.exchanges, write, viewer })
    const standInUrls = new Set(plan.standInUrls)
    const twins = new Map<string, SweptRender>()
    return { viewer, plan, standInUrls, twins, standIns: new Array<SweptRender>() }
  })
  // Every viewer's likely pages first: only what they leave of the clock goes to pages the run merely loaded.
  const queue = [
    ...own.flatMap(o => o.plan.standInUrls.map(url => ({ ...o, url }))),
    ...own.flatMap(o =>
      o.plan.twinUrls.filter(url => !o.standInUrls.has(url)).map(url => ({ ...o, url })),
    ),
  ]
  const remainingMs = (): number => host.budget.remainingMs() ?? 0
  let spend: TwinCaptureSpend = {
    startedWithMs: remainingMs(),
    longestSettledMs: 0,
    unsettledMs: 0,
    clockRanOut: false,
  }
  const allowanceMs = hangAllowanceMs(kind, spend.startedWithMs)
  const likelyCount = own.reduce((n, o) => n + o.plan.standInUrls.length, 0)
  capture: for (const [i, { viewer, url, twins, standIns }] of queue.entries()) {
    const likely = i < likelyCount
    const beforeMs = remainingMs()
    // One hung page of a script hop's capture leaves the likely pages after it half of what it could have taken.
    const shares = kind === 'script_hop' && i < likelyCount - 1 ? 2 : 1
    const hangRoomMs = Math.max(0, allowanceMs - spend.unsettledMs) / shares
    const roomMs = twinVisitRoomOf(likely, beforeMs, hangRoomMs, spend)
    // A spent or unarmed clock is `visitSafely`'s to report: it ends the capture.
    if (beforeMs > 0 && roomMs === 0) {
      countDroppedTwin(host, 'left_to_write')
      continue
    }
    const settled = await visitSafely(host, viewer, url, roomMs)
    const tookMs = beforeMs - remainingMs()
    switch (settled.kind) {
      case 'rendered':
        twins.set(url, settled.render)
        if (likely) standIns.push(settled.render)
        spend =
          settled.render.attestation.hydration?.kind === 'budget_exhausted'
            ? { ...spend, unsettledMs: spend.unsettledMs + tookMs, clockRanOut: true }
            : { ...spend, longestSettledMs: Math.max(spend.longestSettledMs, tookMs) }
        break
      case 'inconclusive':
        countDroppedTwin(host, settled.reason)
        spend = {
          ...spend,
          unsettledMs: spend.unsettledMs + tookMs,
          clockRanOut: spend.clockRanOut || tookMs >= roomMs,
        }
        break
      case 'halted':
        countDroppedTwin(host, settled.halt)
        break capture
      default:
        assertNever(settled, 'VisitSettlement')
    }
  }
  const byViewer = new Map(own.map(o => [o.viewer, o.twins]))
  const standIns = new Map(own.map(o => [o.viewer, o.standIns]))
  return new PrewriteTwins(writer, host.exchanges.length, byViewer, standIns)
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
 * Re-render every page the run names for the write (`runRenderTargetsOf`) after it
 * as each principal distinct from the writer's (`sweepOrderOf`), until one viewer's twin-paired render executes. Each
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
  // Twins only count when captured for this writer, before the write reached the ledger.
  const captured =
    prewrite !== null &&
    PrewriteTwins.isCaptured(prewrite) &&
    prewrite.writer === writer &&
    writeIndex >= prewrite.ledgerLength
      ? prewrite
      : null
  // The visitor revisits only the pages it holds a twin of: a page closed to the public must not read as an unread one.
  // A PRG write binds only a distinct-principal render (its commit witness; a self-render may be a validation flash).
  const viewers = distinctViewersOf({ persona: writer, principal: writerPrincipal }, host)
    .filter(v => !isAnonymous(v) || (captured?.of(v).size ?? 0) > 0)
    .filter(v => bindPlantingWriteViewer(planted, v, host.emitCounter).kind === 'bound')
  if (viewers.length === 0) return { kind: 'no_distinct_principal' }
  const landed = { kind: 'landed', exchange: planted.exchange } as const
  const tours = viewers.map((viewer): ViewerTour => {
    const plan = runRenderTargetsOf({ log: host.log, round: host.exchanges, write: landed, viewer })
    const twins = captured?.of(viewer) ?? new Map<string, SweptRender>()
    const failed = failedManual.get(viewer) ?? new Set()
    return { viewer, plan: isAnonymous(viewer) ? twinnedPlanOf(plan, twins) : plan, twins, failed }
  })
  const candidates: RenderSweepCandidate[] = []
  for (const { plan } of tours) {
    if (plan.fromRunLog > 0) host.emitCounter('coding_prove.browser_render_sweep.run_wide_targets')
    candidates.push(...plan.sessionEndUrls.map(url => ({ kind: 'session_end', url }) as const))
  }
  const swept = new Set<string>()
  let halt: RenderSweepHalt = 'complete'
  const queue = sweepOrderOf(tours)
  let next = 0
  for (const { tour, url } of queue) {
    next += 1
    if (halt !== 'complete') {
      candidates.push({ kind: 'not_visited', url })
      continue
    }
    swept.add(tour.viewer)
    const settled = await settleTarget(host, tour, url, write)
    if (settled.kind === 'halted') halt = settled.halt
    const candidate = settled.kind === 'halted' ? ({ kind: 'not_visited', url } as const) : settled
    candidates.push(candidate)
    // Nothing after the hit can add to it, and a page that never settles would spend the clock the verdict needs.
    if (executedWithTwin(candidate)) break
  }
  const skipped = queue.slice(next).map(({ url }) => ({ kind: 'not_visited', url }) as const)
  const guessed = new Set(tours.flatMap(t => t.plan.guessedUrls))
  const unread = unreadSweptPagesOf([...candidates, ...skipped], guessed)
  return { kind: 'swept', viewers: [...swept], halt, candidates, unread }
}

/** One viewer's pages, its own pre-write twins and the pages its own manual navigations already failed on. */
interface ViewerTour {
  readonly viewer: string
  readonly plan: RunRenderPlan
  readonly twins: ReadonlyMap<string, SweptRender>
  readonly failed: ReadonlySet<NormalizedUrl>
}

/** `plan` cut to the pages `twins` holds as served ones: a page that refused the visitor is closed to the public. */
function twinnedPlanOf(plan: RunRenderPlan, twins: ViewerTour['twins']): RunRenderPlan {
  const held = (urls: readonly string[]) =>
    urls.filter(url => isHttp2xx(twins.get(url)?.documentLoad.status ?? 0))
  return {
    ...plan,
    urls: held(plan.urls),
    guessedUrls: held(plan.guessedUrls),
    loadedOnlyUrls: held(plan.loadedOnlyUrls),
    sessionEndUrls: held(plan.sessionEndUrls),
  }
}

/**
 * The order the deadline should cut: every viewer's likely pages (traced, round and created ones; a viewer's twinned
 * pages first, since only those can confirm, those whose twin never settled last among them: it backs no confirmation, and
 * the page may hang again), and only then the pages any viewer merely loaded during the run.
 */
function sweepOrderOf(
  tours: readonly ViewerTour[],
): readonly { readonly tour: ViewerTour; readonly url: string }[] {
  const likelyOf = ({ plan, twins }: ViewerTour): readonly string[] => {
    const loadedOnly = new Set(plan.loadedOnlyUrls)
    const likely = plan.urls.filter(url => !loadedOnly.has(url))
    const hung = (url: string) => twins.get(url)?.attestation.hydration?.kind === 'budget_exhausted'
    return [
      ...likely.filter(url => twins.has(url) && !hung(url)),
      ...likely.filter(hung),
      ...likely.filter(url => !twins.has(url)),
    ]
  }
  return [
    ...tours.flatMap(tour => likelyOf(tour).map(url => ({ tour, url }))),
    ...tours.flatMap(tour => tour.plan.loadedOnlyUrls.map(url => ({ tour, url }))),
  ]
}

/** One viewer's render of one page, settled against that viewer's own twin and failed navigations. */
async function settleTarget(
  host: RenderSweepHost,
  tour: ViewerTour,
  url: string,
  write: RenderSweepWrite,
): Promise<RenderSweepCandidate | Extract<VisitSettlement, { kind: 'halted' }>> {
  if (tour.failed.has(withoutFragment(url))) {
    host.emitCounter('coding_prove.browser_render_sweep.failed_manual_navigation_skipped')
    return { kind: 'failed_manual_navigation', url }
  }
  const settled = await visitSafely(host, tour.viewer, url)
  if (settled.kind === 'halted') return settled
  host.emitCounter('coding_prove.browser_render_sweep.candidates_visited')
  const candidate = settleCandidate(url, settled, tour.twins.get(url), write)
  if (candidate.kind === 'paired')
    host.emitCounter('coding_prove.browser_render_sweep.prewrite_twin_settled')
  return candidate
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
  if (unservedSilentPage({ ...probe.attestation, ...navigationOf(probe) }))
    return { kind: 'probe_unserved', probe }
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
