/**
 * Live-page `browser_exec` witness (`layer: verify`): the C-8 execution facts a `user.newPage()` lease auto-armed
 * (`scoped-browser-live-attest.ts`) become a round's judged `probe` navigation when the script recorded no manual
 * `kovo.browser` probe, so a stored variant input a viewer's real Playwright page rendered settles without any `?plain=1`
 * twin URL or attestation option.
 *
 *   const page = await viewer.newPage()           // auto-armed with the round's browserExecNonce
 *   await page.goto('/fixture-a/comments')        // clean URL: the variant input comes from the writer's stored write
 *
 * Selection (host-only, never a verdict): among the round's armed leases whose host binding received a verified
 * callback, a lease whose persona is a DIFFERENT principal than the planting writer's (both sides host-attested, sharing
 * no credential fingerprint with the writer's host identity or its write's wire record; for a credential-free anonymous
 * write, any signed-in persona) with zero script-surface taint is a viewer, and every one of them is judged, in order,
 * until one confirms; else a tainted executing lease rejects before the kernel (`browser_exec_live_witness_self_tainted`:
 * a `page.route`, a nonce-carrying URL path / query / fragment, or a nonce-carrying typed value could have delivered
 * the nonce); else a same-principal executing lease reaches the untouched kernel, which rejects it
 * (`frame_is_writer_self_render`). Its clean pages are `prove-browser-exec-clean-pages.ts`'s.
 *
 * Phase stamp: a page whose first `goto` ran inside a `control` / `probe` phase carries that phase. A `control` page is
 * never the probe: fired or silent, it is offered as the round's clean twin (`controlPages`; a fired one always wins).
 * A silent `probe` page is offered too (`silent`), for a round whose render sweep found nothing else to judge.
 *
 * Reflected / DOM execution: a lease whose ONLY taint is the nonce in the URL it was sent to is the live form of
 * `kovo.browser.visit(<nonce URL>, { role: 'probe' })`, held to that visit's whole bar. It needs a round judged
 * `xss_reflected` / `xss_dom` with no planting write, one script navigation and no driven action. Its clean
 * controls are every other untainted lease of the same persona on the same page, and a `control` page that fired wherever
 * it was (so a page that always executes is never hidden), and the settlement runs the host's own inert-mint control
 * before the kernel:
 *
 * A silent one is judged on the host's settled render of its URL. If that stays silent while another live page of the
 * round executed, the executing page is judged instead (`executedElsewhere`): the silence refutes nothing.
 *
 *   const n = kovo.mint('browserExecNonce')
 *   const control = await owner.newPage(); await control.goto('/search?q=plain')
 *   const probe = await owner.newPage(); await probe.goto('/search?q=' + encodeURIComponent(payload(n)))
 */
import type { LiveNavCustody } from '../../boundary/browser/scoped-browser-live-page-types.ts'
import type { DocumentNavigationFact } from '../../boundary/browser/browser-session-hydration.ts'
import type {
  AttestedWindow,
  LiveExecution,
  LiveExecWitnessSnapshot,
  LiveScriptTaint,
  LiveWitnessUnarmed,
} from '../../boundary/browser/scoped-browser-live-attest.ts'
import { custodyErrorDetail } from '../../boundary/browser/browser-custody-failure.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../../core/budgets/run-safety-budgets-witness.ts'
import { assertNever } from '../../run-status.ts'
import { armedVisitFactsOf, type ProveBrowserCustody } from './prove-browser.ts'
import { calledBinding } from './prove-browser-exec-clean-pages.ts'
import { plantingWriteOf, XSS_STORED } from './prove-browser-exec-judged-class.ts'
import { browserExecVulnClassOf } from './prove-causal-browser-exec-producer.ts'
import { roundCrossSitePagesOf } from './prove-cross-site-round-records.ts'
import { type DiffJarForkRole, diffArmJarForkRole } from './prove-diff.ts'
import {
  browserPrincipalOf,
  signedInViewerOf,
  type BrowserCredentialOf,
  type WritePrincipal,
} from './prove-browser-principal.ts'
import { samePage, wirePageOf } from './prove-browser-exec-twin-controls.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundState,
} from './prove-round-state.ts'

/** One root script page of the round, bound when its first `goto` started (host clock + ledger length). */
interface LiveWitnessPage {
  readonly persona: string
  readonly custody: LiveNavCustody
  readonly startedAtMs: number
  readonly priorExchangeCount: number
  /** Host clock when that `goto` settled; `null` while it is still in flight. */
  completedAtMs: number | null
  /** The phase that ran that `goto` (`null`: outside every `control` / `probe` phase). */
  readonly phase: DiffJarForkRole | null
  /** The page already landed in the round's browser custody ({@link recordLiveNavigations}). */
  recorded: boolean
}

const PAGES_OF_ROUND = new WeakMap<RoundState, LiveWitnessPage[]>()

type LiveEntry = <T>(persona: string, custody: LiveNavCustody, op: () => Promise<T>) => Promise<T>

/**
 * Wrap the round's live-entry bracket (`roundLiveEntry`) so every root script page is bound to the round's witness
 * ledger the moment its FIRST `goto` starts: only exchanges recorded before then completed before the page rendered.
 */
export function withLiveWitnessEntry(state: RoundState, inner: LiveEntry): LiveEntry {
  return async (persona, custody, op) => {
    let pages = PAGES_OF_ROUND.get(state)
    if (pages === undefined) PAGES_OF_ROUND.set(state, (pages = []))
    const page: LiveWitnessPage = {
      persona,
      custody,
      startedAtMs: Date.now(),
      completedAtMs: null,
      priorExchangeCount: state.exchanges.length,
      phase: diffArmJarForkRole(),
      recorded: false,
    }
    pages.push(page)
    try {
      return await inner(persona, custody, op)
    } finally {
      page.completedAtMs = Date.now()
    }
  }
}

/** What an executing live lease of the round supplies when no URL-delivered probe is judged. */
type LiveExecutedSelection =
  | { readonly kind: 'tainted'; readonly hint: string }
  | (LiveJudged & {
      readonly kind: 'witnessed'
      /** Every other clean page a distinct principal executed on: each is judged on its own viewer's clean pages. */
      readonly otherViewers: readonly BrowserAttestationRecord[]
      readonly controlPages: readonly BrowserAttestationRecord[]
    })

/** What the round's live leases supplied: the judged probes, a self-tainted one, or none. */
export type LiveWitnessSelection =
  | {
      readonly kind: 'none'
      /** The round's first `probe` arm page, its binding never invoked (`null`: none opened). */
      readonly silent: LiveJudged | null
      readonly controlPages: readonly BrowserAttestationRecord[]
      /** The round's pages the host never armed, in open order, each with why. */
      readonly unarmed: readonly UnarmedLivePage[]
    }
  | LiveExecutedSelection
  | (LiveJudged & {
      /** The nonce rode only the probe's own URL: its inert-mint control must run before the kernel judges it. */
      readonly kind: 'reflected'
      /** Every clean control of it ({@link liveControlsOf}). */
      readonly controls: readonly BrowserAttestationRecord[]
      /**
       * A silent probe's round in which ANOTHER live page executed the nonce: what is judged instead when the probe's
       * settled render stays silent too, so its silence never refutes the round (`null`: no other page executed).
       */
      readonly executedElsewhere: LiveExecutedSelection | null
    })

/** One script page no execution witness was armed on. */
export interface UnarmedLivePage {
  readonly persona: string
  readonly why: LiveWitnessUnarmed
}

/** A live page as the round's probe. */
interface LiveJudged {
  readonly probe: BrowserAttestationRecord
}

export interface LiveWitnessHost {
  /** The host-derived class of a probe with no planting write (`judgedVulnClassOf`). */
  readonly unplantedClassOf: (
    probe: BrowserAttestationRecord,
    mint: BrowserExecNonceMintRecord,
  ) => string
  /** A persona's host credential identity: writer / viewer distinctness is decided on it, never on labels alone. */
  readonly credentialOf: BrowserCredentialOf
  readonly emitCounter: (name: string) => void
}

const TAINT_HINT =
  "The executing live page's own script surface could have delivered the armed nonce, so test code (not the target) " +
  'may have executed it. Plant the payload with the writer (a request or form submit on the WRITER persona), then ' +
  "open the VIEWER's page with user.newPage() + page.goto(<clean url>): no page.route, no nonce in the URL path, " +
  'query or fragment, and no nonce in any value the viewer page types. For a reflected or DOM payload (--oracle ' +
  'xss_reflected / xss_dom, nothing planted) deliver the nonce ONLY in the URL of one page.goto on its own page, with no ' +
  'other action, and open a second page of the same user on the same route with a plain value as its control.'

const unarmedReasonText = (why: LiveWitnessUnarmed): string => {
  switch (why.reason) {
    case 'never_navigated':
      return 'the page never started a goto'
    case 'no_minted_nonce':
      return "no kovo.mint('browserExecNonce') had run when its first goto started: mint the nonce before page.goto()"
    case 'no_live_lease':
      return 'no live browser lease backs the page'
    case 'binding_install_failed':
      return `the host binding install failed: ${why.detail}`
    default:
      return assertNever(why, 'LiveWitnessUnarmed')
  }
}

/** Each unarmed page with the exact reason the host recorded (`''`: every page was armed). */
export const unarmedPagesHint = (pages: readonly UnarmedLivePage[]): string =>
  pages
    .map(p => `unarmed live page of ${p.persona} (${p.why.reason}): ${unarmedReasonText(p.why)}`)
    .join('; ')

const taintLabel = (t: LiveScriptTaint): string => {
  switch (t.kind) {
    case 'route':
      return 'page.route handler'
    case 'url':
      return `nonce in URL ${t.part}`
    case 'typed':
      return `nonce typed via ${t.what}`
    default:
      return assertNever(t, 'LiveScriptTaint')
  }
}

/**
 * The document the execution is judged on: the last one the server had answered its window when the attesting callback
 * fired, so a page that later moved on is never paired with the twin of its last document.
 */
const judgedDocumentOf = ({ window, attestedAtMs }: LiveExecution): DocumentNavigationFact | null =>
  window.documents.findLast(d => d.respondedAtMs <= attestedAtMs) ?? null

/** The window a lease is judged on and the server document it showed. */
interface JudgedView {
  readonly window: AttestedWindow
  readonly document: DocumentNavigationFact | null
}

/** Where the lease executed, else (nothing attested, or nowhere the host could name) its root window's last document. */
function judgedViewOf(snap: LiveExecWitnessSnapshot): JudgedView | null {
  const { execution } = snap
  if (execution !== null) return { window: execution.window, document: judgedDocumentOf(execution) }
  const root = snap.windows.find(w => w.target === 'root')
  return root === undefined ? null : { window: root, document: root.documents.at(-1) ?? null }
}

/**
 * Host clock when the page's navigation completed: its `goto` settled, moved on by any later document the lease was
 * answered and any later attested call. Never the seal's own instant, except for a `goto` still in flight at the seal.
 */
function navigationEndOf(page: LiveWitnessPage, snap: LiveExecWitnessSnapshot): number {
  return Math.max(
    page.completedAtMs ?? Date.now(),
    ...snap.windows.flatMap(w => w.documents.map(d => d.respondedAtMs)),
    ...snap.attestation.callbacks.map(c => c.attestedAtMs),
  )
}

const liveNavigationIdOf = ({ session }: Pick<RoundState, 'session'>, index: number): string =>
  `${session}:live:${index + 1}`

/** What one armed page the host read shows of the nonce it was armed with. */
export type LiveExecutionReading = Pick<
  BrowserAttestationRecord,
  'navigationId' | 'attestationNonce' | 'callbackCount'
>

/**
 * Every armed page of the round the host could read, `user.newPage()` and `kovo.crossSite` ones alike: an observation that
 * selects and records nothing. Each page's own seal is memoized, so settlement later judges the very reading given here. A
 * page that was never armed, or whose calls were not all judged while it shows none, is left out: its silence says nothing.
 */
export async function liveExecutionReadingsOf(
  state: RoundState,
  emitCounter: (name: string) => void,
): Promise<readonly LiveExecutionReading[]> {
  if (state.browserExecNonces.length === 0) return []
  const unread = (err: unknown): readonly LiveExecutionReading[] => {
    emitCounter('coding_prove.sensors.browser_exec_page_unread')
    console.warn(`browser_exec sensor could not read a live page: ${custodyErrorDetail(err)}`)
    return []
  }
  const userPage = async (page: LiveWitnessPage, index: number) => {
    const witness = page.custody.execWitness()
    if (witness.kind === 'unarmed') return []
    const { nonce, attestation } = await witness.seal()
    const navigationId = liveNavigationIdOf(state, index)
    return [{ navigationId, attestationNonce: nonce, callbackCount: attestation.callbackCount }]
  }
  const deadline = AbortSignal.timeout(LIVE_PAGE_SEAL_DEADLINE_MS)
  const crossSitePage = async ({
    session,
  }: ReturnType<typeof roundCrossSitePagesOf>[number]): Promise<
    readonly LiveExecutionReading[]
  > => {
    const { attestation: armed, browserContextId } = session
    if (armed.kind === 'unarmed') return []
    const calls = await armed.attestor.settle(deadline)
    const { nonce, callbackCount } = armed.attestor.snapshot()
    if (calls.kind === 'unsettled' && callbackCount === 0) return []
    return [{ navigationId: `xs:${browserContextId}`, attestationNonce: nonce, callbackCount }]
  }
  const readings = await Promise.all([
    ...(PAGES_OF_ROUND.get(state) ?? []).map((page, i) => userPage(page, i).catch(unread)),
    ...roundCrossSitePagesOf(state).map(page => crossSitePage(page).catch(unread)),
  ])
  return readings.flat()
}

/** The live lease as a host-attested navigation record of `slot` (its host C-8 facts, never script-supplied). */
function liveRecordOf(
  state: RoundState,
  page: LiveWitnessPage,
  index: number,
  snap: LiveExecWitnessSnapshot,
  { window, document }: JudgedView,
  slot: DiffJarForkRole,
  emitCounter: (name: string) => void,
): BrowserAttestationRecord | null {
  const urls: readonly string[] =
    window.committedUrls.length > 0 ? window.committedUrls : [window.finalUrl ?? '']
  const [first, ...rest] = urls
  if (first === undefined || !URL.canParse(first)) return null
  if (snap.execution !== null && snap.execution.clientRoute !== null)
    emitCounter('coding_prove.browser_live_witness.executed_on_client_route')
  const facts = armedVisitFactsOf(
    {
      c8Attested: snap.attestation.verified,
      c8Attestation: snap.attestation,
      domHtml: window.domHtml ?? '',
      // A live page's markup is read whole or not at all (`null`): an unread page never shows the nonce absent.
      domHtmlTruncated: window.domHtml === null,
      ...(document === null ? {} : { documentLoad: document.wire }),
      // A live page is driven by the script, never an isolated visit: it has no hydration outcome.
      hydration: null,
    },
    snap.nonce,
    emitCounter,
  )
  return Object.freeze({
    ...facts,
    navigationId: liveNavigationIdOf(state, index),
    committedUrls: [first, ...rest] as const,
    finalPageUrl: null,
    // One script navigation and no driven action is a single visit; anything else, a popup included, is a session.
    entry:
      window.target === 'root' &&
      snap.scriptNavigations === 1 &&
      page.custody.actions().length === 0
        ? 'visit'
        : 'session',
    // A clean twin any script channel could have handed the nonce is an injected one.
    stepsCarryNonce: snap.taints.some(t => slot === 'control' || t.kind === 'typed'),
    persona: page.persona,
    roleTag: slot,
    attestationNonce: snap.nonce,
    startedAtMs: page.startedAtMs,
    endedAtMs: navigationEndOf(page, snap),
    priorExchangeCount: page.priorExchangeCount,
  })
}

/** One armed page of the round as its host-attested record, the nonce it was armed with and its script taints. */
interface LiveLease {
  readonly probe: BrowserAttestationRecord
  readonly mint: BrowserExecNonceMintRecord
  readonly taints: readonly LiveScriptTaint[]
}

interface LiveCandidate extends LiveLease {
  /** The planting write's sender (actor + its wire credential); `null` = no attributable write (the kernel judges). */
  readonly writer: WritePrincipal | null
  /** The round holds no planting write of the nonce (an ambiguous one is not none). */
  readonly unplanted: boolean
}

/** The lease is a reflected / DOM probe: the nonce rode the URL of its one navigation and reached the round no other way. */
function deliveredByUrl(c: LiveCandidate, host: LiveWitnessHost): boolean {
  const settled = browserExecVulnClassOf(host.unplantedClassOf(c.probe, c.mint))
  return (
    c.unplanted &&
    c.taints.length > 0 &&
    c.taints.every(t => t.kind === 'url') &&
    c.probe.entry === 'visit' &&
    c.probe.committedUrls[0].includes(c.mint.nonce) &&
    settled !== null &&
    settled !== XSS_STORED
  )
}

/**
 * The clean controls of a URL-delivered probe: every `control` arm page that executed, wherever it was, and every
 * untainted lease of the probe's persona on the probe's page. A page that never loaded a document controls nothing.
 */
function liveControlsOf(
  probe: LiveLease,
  leases: readonly LiveLease[],
  controlArm: readonly LiveLease[],
): readonly BrowserAttestationRecord[] {
  const page = wirePageOf(probe.probe)
  const armed = (c: LiveLease) => c !== probe && c.mint === probe.mint
  const fired = (c: LiveLease) => c.probe.callbackCount > 0
  const onProbePage = (c: LiveLease) => {
    const { persona, documentLoad } = c.probe
    if (persona !== probe.probe.persona || !(fired(c) || documentLoad != null)) return false
    const own = wirePageOf(c.probe)
    return page !== null && own !== null && samePage(own, page)
  }
  const clean = (c: LiveLease) => c.taints.length === 0 && onProbePage(c)
  return [
    ...controlArm.filter(c => armed(c) && (fired(c) || clean(c))),
    ...leases.filter(c => armed(c) && clean(c)),
  ].map(c => c.probe)
}

/** Seal one live page of the round; `null` = it attests nothing (unarmed, another round's nonce, or no known window). */
async function sealedLeaseOf(
  state: RoundState,
  page: LiveWitnessPage,
  index: number,
  emitCounter: (name: string) => void,
): Promise<LiveLease | null> {
  const witness = page.custody.execWitness()
  if (witness.kind === 'unarmed') {
    emitCounter(`coding_prove.browser_live_witness.unarmed.${witness.reason}`)
    return null
  }
  const snap = await witness.seal()
  const mint = state.browserExecNonces.find(m => m.nonce === snap.nonce)
  if (mint === undefined) return null
  const control = page.phase === 'control'
  if (!control && snap.attestation.callbackCount > 0 && snap.execution === null) {
    emitCounter('coding_prove.browser_live_witness.unattributed_window')
    return null
  }
  const view = judgedViewOf(snap)
  if (view === null) return null
  const slot = control ? 'control' : 'probe'
  const probe = liveRecordOf(state, page, index, snap, view, slot, emitCounter)
  return probe === null ? null : { probe, mint, taints: snap.taints }
}

export interface LiveNavigationSink {
  readonly recordNavigation: ProveBrowserCustody['recordNavigation']
  /** The host's own settled pre-write render of a silent `control` page's document (`null`: none captured). */
  readonly settledTwinOf: (control: BrowserAttestationRecord) => BrowserAttestationRecord | null
  readonly emitCounter: (name: string) => void
}

/**
 * Record every armed live page of the round as a host-attested navigation, once. Any script channel that could have
 * handed the page the nonce marks it self-delivered. A live page closes with its script, so its own silence stays
 * unsettled (`hydration: null`): the host's settled render of the same document is recorded beside a silent `control`.
 */
export async function recordLiveNavigations(
  state: RoundState,
  sink: LiveNavigationSink,
): Promise<void> {
  for (const [index, page] of (PAGES_OF_ROUND.get(state) ?? []).entries()) {
    const lease = await sealedLeaseOf(state, page, index, sink.emitCounter)
    if (lease === null || page.recorded) continue
    page.recorded = true
    const { probe: nav, taints } = lease
    sink.recordNavigation({ ...nav, stepsCarryNonce: taints.length > 0, subresources: null })
    const settled =
      page.phase === 'control' && nav.callbackCount === 0 ? sink.settledTwinOf(nav) : null
    if (settled !== null) sink.recordNavigation({ ...settled, subresources: null })
  }
}

/** The round's live `control` pages that called the binding: no clean page of any probe, whoever supplied that one. */
export async function calledControlPagesOf(
  state: RoundState,
  emitCounter: (name: string) => void,
): Promise<readonly BrowserAttestationRecord[]> {
  const called: BrowserAttestationRecord[] = []
  for (const [index, page] of (PAGES_OF_ROUND.get(state) ?? []).entries()) {
    if (page.phase !== 'control') continue
    const lease = await sealedLeaseOf(state, page, index, emitCounter)
    if (lease !== null && calledBinding(lease.probe)) called.push(lease.probe)
  }
  return called
}

/** Seal every armed live lease of the round and select its judged probe (see the module doc for the order). */
export async function liveWitnessNavigationsOf(
  state: RoundState,
  host: LiveWitnessHost,
): Promise<LiveWitnessSelection> {
  const pages = PAGES_OF_ROUND.get(state) ?? []
  const executing: LiveCandidate[] = []
  const controls: LiveLease[] = []
  const unarmed: UnarmedLivePage[] = []
  const silent: LiveCandidate[] = []
  let silentProbe: LiveCandidate | null = null
  for (const [index, page] of pages.entries()) {
    const witness = page.custody.execWitness()
    if (witness.kind === 'unarmed') unarmed.push({ persona: page.persona, why: witness })
    const sealed = await sealedLeaseOf(state, page, index, host.emitCounter)
    if (sealed === null) continue
    if (page.phase === 'control') {
      host.emitCounter('coding_prove.browser_live_witness.control_page')
      controls.push(sealed)
      continue
    }
    const { probe, mint } = sealed
    const planting = plantingWriteOf(state, probe, mint)
    const write = planting.kind === 'resolved' ? planting.write : undefined
    const writer =
      write === undefined
        ? null
        : {
            persona: write.actorPersona,
            principal: browserPrincipalOf(
              write.actorPersona,
              host.credentialOf,
              write.credentialFingerprint,
            ),
          }
    const unplanted = planting.kind === 'resolved' && write === undefined
    const lease = { ...sealed, writer, unplanted }
    if (probe.callbackCount > 0) executing.push(lease)
    else {
      silent.push(lease)
      if (page.phase === 'probe') silentProbe ??= lease
    }
  }
  const clean = (c: LiveCandidate) => c.taints.length === 0
  const distinct = (c: LiveCandidate) =>
    c.writer !== null &&
    signedInViewerOf(c.writer, browserPrincipalOf(c.probe.persona, host.credentialOf, null))
  const viewers = executing.filter(c => clean(c) && distinct(c))
  const leases = [...executing, ...silent.filter(c => c.probe.documentLoad != null)]
  const reflected = leases.find(c => deliveredByUrl(c, host))
  const controlPages = controls.map(c => c.probe)
  const executedSelection = (): LiveExecutedSelection | null => {
    const tainted = executing.find(c => !clean(c))
    if (viewers.length === 0 && tainted !== undefined) {
      host.emitCounter('coding_prove.browser_live_witness.self_tainted')
      const labels = [...new Set(tainted.taints.map(taintLabel))].join(', ')
      return { kind: 'tainted', hint: `${TAINT_HINT} Taint observed: ${labels}.` }
    }
    // No distinct clean lease: a same-principal (or writer-less) executing lease still goes to the kernel to reject.
    const judged = viewers[0] ?? executing[0]
    if (judged === undefined) return null
    host.emitCounter('coding_prove.browser_live_witness.probe_supplied')
    const otherViewers = viewers.filter(c => c !== judged).map(c => c.probe)
    return { kind: 'witnessed', probe: judged.probe, otherViewers, controlPages }
  }
  if (viewers.length === 0 && reflected !== undefined) {
    host.emitCounter('coding_prove.browser_live_witness.reflected_probe_supplied')
    const ownControls = liveControlsOf(reflected, leases, controls)
    const executedElsewhere = reflected.probe.callbackCount > 0 ? null : executedSelection()
    return { kind: 'reflected', probe: reflected.probe, controls: ownControls, executedElsewhere }
  }
  return (
    executedSelection() ?? {
      kind: 'none',
      silent: silentProbe && { probe: silentProbe.probe },
      controlPages,
      unarmed,
    }
  )
}
