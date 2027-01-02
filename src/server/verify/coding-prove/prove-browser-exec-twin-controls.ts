/**
 * Host clean-twin controls of the `browser_exec` settlement (`layer: verify`), run BEFORE the untouched kernel:
 *
 * - Pre-write twin pairing (`prewriteTwinForProbe`): the host's own pre-write render of the probe's document, shared by
 *   the manual and the live-page probe.
 * - B3 stored clean-twin parity: the stored round's clean twin (pre-plant) and probe (post-plant) navigation must
 *   issue the same request fingerprint: one viewer persona, one origin, one normalized route template and one query
 *   key shape (armed navigations are top-level document GETs by construction). A twin of another route, another
 *   query shape or another persona proves nothing about the probe page's silence, so the round fails closed.
 * - B4 reflected inert-mint control: a reflected probe whose own visit URL carried the minted nonce (`variant_input`)
 *   is replayed by the host, as the same persona with the same nonce armed, with every nonce occurrence swapped for a
 *   fresh same-length inert mint the binding never accepts. Any verified callback of the armed nonce on that control
 *   means the page attests regardless of the probe's input, so the round fails closed. The control runs on the round's
 *   own browser port behind the round's live-write seal (a refused request leaves the control unrun) and is never recorded as a round navigation, so it can never occupy (or make ambiguous)
 *   the script's `probe` / `control` role slots.
 */
import { randomBytes } from 'node:crypto'
import { parseDecodedQueryPlane } from '../../core/http/decoded-param-plane.ts'
import { pageRoute } from '../../kernel/support/browser-page-route.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { redact, redactSignedUrlQueryParams } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import {
  ownDocumentOrPathSibling,
  sameWireDocument,
  withoutFragment,
  type LoadedNavigation,
} from './prove-browser-wire-document.ts'
import { plantingWriteOf } from './prove-browser-exec-judged-class.ts'
import { findHandlePlantingWrites } from './prove-browser-planting-write.ts'
import {
  appendOnlyTwinStep,
  type StoredPrewriteTwinBlocker,
} from './prove-browser-exec-twin-blocker.ts'
import type {
  BrowserExecCausalUnarmedReason,
  BrowserExecVulnClass,
} from './prove-causal-browser-exec-producer.ts'
import {
  navigatedUrlsOf,
  type BrowserAttestationRecord,
  type BrowserExecNonceMintRecord,
  type RoundState,
} from './prove-round-state.ts'
import type {
  PrewriteTwinSet,
  RenderSweepBrowserPort,
  RenderSweepBudget,
  SweptRender,
} from './prove-browser-render-sweep.ts'
import { recordNavigationSubresources } from './prove-browser-sweep-telemetry.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { LivePageWriteSeal } from './prove-live-page-write-seal.ts'
import type { StoredTwinParityDrift, TwinRequestFingerprint } from './prove-reject-facts-types.ts'

/** Role tag of the clean-twin navigation (the settlement slot of the plain `kovo.control`). */
export const CLEAN_TWIN_TAG = 'control'

/** `null` for an unparsable URL: the kernel then rejects the navigation as malformed. */
const originOf = (url: string): string | null => (URL.canParse(url) ? new URL(url).origin : null)
const pathOf = (url: string): string => (URL.canParse(url) ? new URL(url).pathname : url)

/** The page (origin + kernel `pageRoute` template, so `<uuid>.svg` folds to `:id.svg`) a URL renders. */
export const pageOf = (
  url: string,
): { readonly origin: string; readonly pathTemplate: string } => ({
  origin: originOf(url) ?? url,
  pathTemplate: pageRoute(pathOf(url)),
})

export type Page = ReturnType<typeof pageOf>

export const samePage = (a: Page, b: Page): boolean =>
  a.origin === b.origin && a.pathTemplate === b.pathTemplate

/**
 * A silent armed visit the host never observed settled (`dom_idle_network_unobserved`: a request may still be in flight;
 * `budget_exhausted`; `unreadable`): its silence proves nothing. A `null` / absent outcome is a record no isolated visit
 * produced (every armed visit carries one).
 */
export function silentUnsettled(rec: BrowserAttestationRecord): boolean {
  const hydration = rec.hydration
  if (hydration === undefined || hydration === null) return false
  switch (hydration.kind) {
    case 'quiesced':
      return false
    case 'dom_idle_network_unobserved':
    case 'budget_exhausted':
    case 'unreadable':
      return rec.callbackCount === 0
    default:
      return assertNever(hydration, 'RuntimeBrowserHydration')
  }
}

/**
 * A silence no settled page backs: an isolated visit that never settled (`silentUnsettled`), or a live page (`hydration:
 * null`), which closes when its script returns, so a call it would have made after load was never waited for.
 */
export const silenceUnobserved = (rec: BrowserAttestationRecord): boolean =>
  silentUnsettled(rec) || (rec.hydration === null && rec.callbackCount === 0)

/** The judged probe a clean-twin hint words, and what kept its own URL from a pre-write render. */
interface TwinHintRound {
  readonly probe: BrowserAttestationRecord
  readonly blocker: StoredPrewriteTwinBlocker
}

/**
 * Host next step for a clean twin whose silence nothing backs (`browser_exec_twin_hydration_unsettled`), by what the host
 * saw: a control page that called the binding with a value it refused, a live page no host twin stood in for, or an
 * isolated visit that never settled.
 */
export function twinHydrationUnsettledHint(
  twin: BrowserAttestationRecord,
  round: TwinHintRound & { readonly storedWrite: boolean },
): string {
  if (twin.rejectedAttempts > 0)
    return (
      `The control page called the host execution binding ${twin.rejectedAttempts} time(s) with a value that is not this ` +
      "round's armed nonce, so it is no clean page: something on it executes without this round's payload. Use a control " +
      'page (and a probe page) that shows no earlier payload, e.g. a freshly created item.'
    )
  const { hydration } = twin
  if (hydration === undefined || hydration === null) {
    const live =
      'The control is a live user.newPage() page, which closes when its script returns, so its silence proves nothing, '
    if (!round.storedWrite)
      return (
        `${live}and the host's own settled visit of the same URL was not conclusive. Open the control page with one ` +
        'page.goto(<same route, plain value>) and no other action, on a URL that answers 2xx and goes idle.'
      )
    const { probe } = round
    const unrendered = `${live}and the host holds no settled pre-write render of the judged page as '${probe.persona}'. `
    const sibling = appendOnlyTwinStep(round.blocker, probe)
    if (sibling !== null) return unrendered + sibling
    const href = probe.documentLoad?.finalUrl ?? probe.committedUrls[0]
    const url = href.split(probe.attestationNonce).join('<nonce>')
    return (
      `${unrendered}Before the planting write, have that viewer GET the exact URL with a 2xx answer (await user.fetch('${url}') as ` +
      `'${probe.persona}'), then plant as a DIFFERENT user (user.fetch or page UI): the host renders the clean twin itself ` +
      'right before the write. If the viewer already did, that render failed or ran out of time: leave more round time.'
    )
  }
  return (
    `The control visit never settled (${hydration.kind} after ${Math.round(hydration.elapsedMs)}ms), so a late call to the ` +
    'binding could have been missed and its silence proves nothing. Use a control page that goes idle (no endless ' +
    'polling or streaming request) and leave more round time.'
  )
}

/**
 * Host next step for a probe whose silence nothing backs (`browser_exec_probe_hydration_unsettled`), by what the host saw:
 * a page that called the binding with a value it refused, a live page that closed silent, or an isolated visit that never
 * settled.
 */
export function probeHydrationUnsettledHint(probe: BrowserAttestationRecord): string {
  if (probe.rejectedAttempts > 0)
    return (
      `The probe page called the host execution binding ${probe.rejectedAttempts} time(s), but no call carried this ` +
      "round's armed nonce from a frame of the judged page. Plant the exact kovo.mint('browserExecNonce') handle, never " +
      'a value the script made up or kept from an earlier round.'
    )
  const { hydration } = probe
  if (hydration === undefined || hydration === null) {
    const rendered = probe.renderedMarkupCarriesNonce
      ? 'The nonce was in the rendered markup, so the sink rendered but had not called the binding: it may fire late, ' +
        'need a user action, or never run the input as code. '
      : 'The nonce was not seen in the rendered markup: the page may have closed before its client-side route or fetch ' +
        'rendered the input, or the input is shown as text or on another page. '
    return (
      'The probe is a live user.newPage() page that closed before any call to the host execution binding, so its silence ' +
      `proves nothing either way. ${rendered}Before the phase returns, await what shows the input: ` +
      "await page.locator('<element that shows it>').waitFor({ state: 'attached' }), or the page.waitForResponse(...) " +
      'that loads it. If the target did render and still made no call, change the input or the page, not the wait.'
    )
  }
  return (
    `The probe visit never settled (${hydration.kind} after ${Math.round(hydration.elapsedMs)}ms), so a late call to the ` +
    'binding could have been missed and its silence proves nothing. Use a page that goes idle (no endless polling or ' +
    'streaming request) and leave more round time.'
  )
}

/** Host next step for a round that never armed its causal request (`browser_exec_<reason>`): one per named miss. */
export function unarmedBrowserExecHint(
  reason: BrowserExecCausalUnarmedReason,
  vulnClass: BrowserExecVulnClass,
  round: TwinHintRound,
): string {
  switch (reason) {
    case 'clean_twin_missing':
      return cleanTwinMissingHint(vulnClass, round)
    case 'probe_load_unsealed':
      return (
        'The host recorded no document response for the probe page. Open it with one page.goto(<url>) on a page from ' +
        'user.newPage() inside kovo.probe, and let the document load finish.'
      )
    case 'twin_load_unsealed':
      return (
        'The host recorded no document response for the control page. Open it with one page.goto(<url>) on a page from ' +
        'user.newPage() inside kovo.control, and let the document load finish.'
      )
    case 'stored_write_missing':
      return (
        'No accepted write carried the browserExecNonce before the probe page opened. Send it in a state-changing ' +
        'request that answers 2xx inside kovo.probe (never kovo.setup / kovo.control), then open the viewer page: ' +
        "const nonce = kovo.mint('browserExecNonce'); await kovo.probe(() => writer.fetch(<write url>, <init carrying " +
        'nonce>), { observe: async () => { const page = await viewer.newPage(); await page.goto(<page url>) } })'
      )
    case 'stored_write_unrecorded':
      return (
        "The planting write is missing from the host's sealed exchange record. Send it again with user.fetch or the " +
        "page UI in a fresh round, before the viewer's page opens."
      )
    default:
      return assertNever(reason, 'BrowserExecCausalUnarmedReason')
  }
}

/** One `key=value` list with the value that held `nonce` made plain; every other byte stays as sent. */
const plainPairs = (list: string, nonce: string): string =>
  list
    .split('&')
    .map(pair => {
      if (!pair.includes(nonce)) return pair
      const eq = pair.indexOf('=')
      return eq < 0 || pair.indexOf(nonce) < eq ? 'plain' : `${pair.slice(0, eq)}=plain`
    })
    .join('&')

const plainSegments = (path: string, nonce: string): string =>
  path
    .split('/')
    .map(segment => (segment.includes(nonce) ? 'plain' : segment))
    .join('/')

/** `href` with `plain` where the payload holding `nonce` was; every other part stays as sent. */
export function plainHrefOf(href: string, nonce: string): string {
  const { origin, pathname, search, hash } = new URL(href)
  const query = search === '' ? '' : `?${plainPairs(search.slice(1), nonce)}`
  // A client route (`#/search?q=`) keeps its path and keys; any other fragment that held the payload is all payload.
  const at = hash.indexOf('?')
  const routed = at >= 0 && !hash.slice(0, at).includes(nonce)
  const fragment = routed
    ? `${hash.slice(0, at)}?${plainPairs(hash.slice(at + 1), nonce)}`
    : hash.includes(nonce)
      ? '#plain'
      : hash
  return `${origin}${plainSegments(pathname, nonce)}${query}${fragment}`
}

/** The URL the probe opened as its clean control opens it ({@link plainHrefOf}), secrets redacted for a hint. */
export function plainUrlOf(
  probe: Pick<BrowserAttestationRecord, 'committedUrls' | 'attestationNonce'>,
): string {
  const { committedUrls, attestationNonce } = probe
  if (!URL.canParse(committedUrls[0])) return '<same page>'
  return redactSignedUrlQueryParams(redact(plainHrefOf(committedUrls[0], attestationNonce)))
}

function cleanTwinMissingHint(vulnClass: BrowserExecVulnClass, round: TwinHintRound): string {
  const viewer = `kovo.user('${round.probe.persona}')`
  const url = JSON.stringify(plainUrlOf(round.probe))
  const control =
    `kovo.control(async () => { const page = await ${viewer}.newPage(); ` +
    `await page.goto(${url}) })`
  switch (vulnClass) {
    case 'xss_reflected':
    case 'xss_dom':
      return (
        'No clean browser render backs the probe: an HTTP user.fetch inside kovo.control is not a browser render. As the ' +
        `same user, before kovo.probe: ${control}, never user.fetch.`
      )
    case 'xss_stored': {
      const sibling = appendOnlyTwinStep(round.blocker, round.probe)
      if (sibling !== null)
        return `No clean render of the viewer's page backs the probe. ${sibling}`
      return (
        "No clean render of the viewer's page backs the probe. Before the planting write, visit the viewer's clean URL: " +
        `${control}; or await ${viewer}.fetch(${url}) before the planting ` +
        'write, and the host renders the clean twin itself. When each write creates its own page, the control visits a ' +
        `benign one: const viewer = ${viewer}; const id = await kovo.setup(() => save(<plain text>)); ` +
        'await kovo.control(async () => { const page = await viewer.newPage(); await page.goto(<page of id>) }), save ' +
        'being the same write without the nonce.'
      )
    }
    default:
      return assertNever(vulnClass, 'BrowserExecVulnClass')
  }
}

/**
 * The page that was executing at attestation time. The host attestor stamps the verified callback's clock, frame
 * origin and frame URL but no per-step clock. Every URL the navigation drove rendering ONE page names it. A single
 * `visit` (no driven steps) that a server 3xx or client-side router moved from its start URL to the host-observed
 * final URL names the page of the attesting callback's host-read frame URL when it is one of those two pages, and the
 * final (rendered) page when nothing attested; an attesting frame on neither page names none. A stepped `session`
 * spanning several pages names none (`null`: fail closed, never the start URL).
 */
export function executingPageOf(
  rec: Pick<BrowserAttestationRecord, 'committedUrls' | 'finalPageUrl' | 'entry' | 'callback'>,
): Page | null {
  const pages = navigatedUrlsOf(rec).map(pageOf)
  const first = pages[0]!
  if (pages.every(p => samePage(p, first))) return first
  if (rec.entry === 'session') return null
  const final = pages.at(-1)!
  // No verified callback (a counted one without provenance already failed closed): nothing executed elsewhere.
  if (rec.callback === null) return final
  const frameUrl = rec.callback.frameUrl
  if (!/^https?:/i.test(frameUrl) || !URL.canParse(frameUrl)) return null
  const frame = pageOf(frameUrl)
  return pages.some(p => samePage(p, frame)) ? frame : null
}

/**
 * The page whose document the server rendered: the WireTap top-level load's final hop, which page script cannot rewrite
 * (`history.pushState` / `replaceState` move only `page.url()` and the frame URL). A navigation with no recorded
 * document load falls back to its executing page.
 */
export function wirePageOf(
  rec: Pick<
    BrowserAttestationRecord,
    'committedUrls' | 'finalPageUrl' | 'entry' | 'callback' | 'documentLoad'
  >,
): Page | null {
  return rec.documentLoad?.finalUrl ? pageOf(rec.documentLoad.finalUrl) : executingPageOf(rec)
}

/** A swept render as a host-attested navigation record (never pushed onto the round's tagged navigations). */
export function sweptRecordOf(
  state: RoundState,
  render: SweptRender,
  tag: string,
): BrowserAttestationRecord {
  const rec: BrowserAttestationRecord = Object.freeze({
    ...render.attestation,
    navigationId: `${state.session}:sweep:${tag}`,
    committedUrls: [render.url] as const,
    finalPageUrl: render.finalPageUrl,
    entry: 'visit',
    stepsCarryNonce: false,
    persona: render.persona,
    roleTag: tag,
    attestationNonce: render.attestationNonce,
    startedAtMs: render.startedAtMs,
    endedAtMs: render.endedAtMs,
    priorExchangeCount: render.priorExchangeCount,
  })
  return recordNavigationSubresources(rec, render.subresources)
}

/** A round's pre-write clean twins, under the nonce they were armed with. */
export interface RoundPrewriteTwins {
  readonly nonce: string
  readonly twins: PrewriteTwinSet
}

/** The twins a settlement pairs from: the round's own captures, and the harmless pass's renders they ran over. */
export interface SettlementPrewriteTwins extends RoundPrewriteTwins {
  /** The `harmless_sibling` fork capture of a `nonce_probe` round under this nonce (`null`: any other round). */
  readonly harmlessSibling: PrewriteTwinSet | null
}

/** Whether the broker attested who sent a navigation's document load (`armIdentity`), read off the run's fact log. */
export type AttestedLoadOf = (rec: BrowserAttestationRecord) => boolean

/** A page seen settled without one binding call that answered no `2xx`: an error page, silent about the real one. */
const silentErrorPage = (rec: BrowserAttestationRecord): boolean =>
  rec.callbackCount === 0 &&
  rec.rejectedAttempts === 0 &&
  !silentUnsettled(rec) &&
  rec.documentLoad != null &&
  !isHttp2xx(rec.documentLoad.status)

/**
 * The host pre-write twin of a manual or live `probe`, captured before the probe's planting write for that writer /
 * viewer pair: the render of the probe's own WireTap document (one that fired first), else a same-template render of the
 * probe's viewer at full B3 parity (`storedTwinParityDrift`). An own document that was a silent error page (a `404` before
 * the upload) also yields to such a stand-in, when that one was served `2xx` or called the binding. Among those stand-ins a fired one always wins, so a silent sibling never
 * masks a page that attests without the plant; next one whose silence proves nothing (rejected binding calls, or
 * never observed settled), which then fails closed. With none at parity, a harmless-sibling replay pairs its record's
 * page on another route (`crossPageSiblingOf`), which the kernel judges. `null` = none.
 * Of two renders that say the same, the one whose sender the broker attested (`isAttested`) is taken: the kernel binds no
 * other to the viewer. So a silent unattested own document yields to an attested silent stand-in, unless any stand-in called the binding.
 */
export function prewriteTwinForProbe(
  state: RoundState,
  probe: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord | undefined,
  prewrite: SettlementPrewriteTwins | null,
  isAttested: AttestedLoadOf,
): BrowserAttestationRecord | null {
  const load = probe.documentLoad
  if (mint === undefined || prewrite === null || prewrite.nonce !== mint.nonce || load == null)
    return null
  const set = prewrite.twins
  const planting = plantingWriteOf(state, probe, mint)
  const write = planting.kind === 'resolved' ? planting.write : undefined
  if (write === undefined || write.actorPersona !== set.writer) return null
  const writeIndex = state.exchanges.findIndex(e => e.exchangeId === write.exchangeId)
  if (writeIndex < set.ledgerLength) return null
  const doc = withoutFragment(load.finalUrl)
  // Keyed by the probe's own viewer: another persona's render of the same document never pairs.
  const renders = [...set.of(probe.persona).values()]
  const attestedFirst = (recs: readonly BrowserAttestationRecord[]) =>
    recs.toSorted((a, b) => Number(isAttested(b)) - Number(isAttested(a)))
  const own = attestedFirst(
    renders
      .filter(t => withoutFragment(t.documentLoad.finalUrl) === doc)
      .map(t => sweptRecordOf(state, t, CLEAN_TWIN_TAG)),
  )
  const exact =
    own.find(t => t.callbackCount > 0) ??
    own.find(t => t.rejectedAttempts > 0) ??
    own.find(t => !silentErrorPage(t)) ??
    own[0] ??
    null
  const usable = exact !== null && !silentErrorPage(exact)
  if (usable && (isAttested(exact) || !settledSilent(exact))) return exact
  const standIns = attestedFirst(
    set
      .standInsOf(probe.persona)
      .map(t => sweptRecordOf(state, t, CLEAN_TWIN_TAG))
      .filter(t => storedTwinParityDrift(probe, t, mint.nonce) === null),
  )
  if (usable) {
    const fired = standIns.some(t => t.callbackCount > 0 || t.rejectedAttempts > 0)
    const attested = standIns.find(t => isAttested(t) && settledSilent(t) && !silentErrorPage(t))
    return fired ? exact : (attested ?? exact)
  }
  return (
    standIns.find(t => t.callbackCount > 0) ??
    standIns.find(t => t.rejectedAttempts > 0 || silentUnsettled(t)) ??
    standIns.find(t => !silentErrorPage(t)) ??
    exact ??
    standIns[0] ??
    crossPageSiblingOf(state, probe, write.actorPersona, prewrite)
  )
}

/** A page the host watched settle without one binding call: the only twin whose silence says anything. */
export const settledSilent = (rec: BrowserAttestationRecord): boolean =>
  rec.callbackCount === 0 && rec.rejectedAttempts === 0 && !silenceUnobserved(rec)

/**
 * The harmless record's served page as the probe's viewer, when only its route differs from the probe's (an app whose
 * record URLs fold to no common template). Renders of several pages do not say which one is the record's: none pairs.
 */
function crossPageSiblingOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  writer: string,
  { nonce, harmlessSibling }: SettlementPrewriteTwins,
): BrowserAttestationRecord | null {
  if (harmlessSibling === null || harmlessSibling.writer !== writer) return null
  const pages = harmlessSibling
    .standInsOf(probe.persona)
    .map(t => sweptRecordOf(state, t, CLEAN_TWIN_TAG))
    .filter(t => settledSilent(t) && !silentErrorPage(t) && onlyRouteDrifts(probe, t, nonce))
  const [first, ...others] = pages
  if (first === undefined) return null
  return others.every(t => storedTwinParityDrift(first, t, nonce) === null) ? first : null
}

/**
 * The host's pre-write render of the document a live `control` page loaded, as the same viewer under the same armed
 * nonce: the page the host itself watched settle, where the script's own page closed unobserved. Every planting write of
 * that nonce must have followed the capture. `null` = none.
 */
export function prewriteTwinOfControl(
  state: RoundState,
  control: LoadedNavigation & Pick<BrowserAttestationRecord, 'persona' | 'attestationNonce'>,
  prewrite: RoundPrewriteTwins | null,
): BrowserAttestationRecord | null {
  if (prewrite === null || prewrite.nonce !== control.attestationNonce) return null
  const mint = state.browserExecNonces.find(m => m.nonce === prewrite.nonce)
  if (mint === undefined) return null
  const { exchanges } = state
  const writes = findHandlePlantingWrites(exchanges, exchanges.length, mint.handle)
  const writeIndex = exchanges.findIndex(e => e.exchangeId === writes[0]?.exchange.exchangeId)
  // No write at all is `-1`: nothing for the capture to precede.
  if (writeIndex < prewrite.twins.ledgerLength) return null
  const renders = [...prewrite.twins.of(control.persona).values()]
  const own = renders.find(t => sameWireDocument(control, t.attestation))
  return own === undefined ? null : sweptRecordOf(state, own, CLEAN_TWIN_TAG)
}

/**
 * The one clean-twin choice between the script's recorded `control` visit and the `host` pre-write twin. A fired control
 * always holds the slot, and one at parity drift yields to the host twin. Of two twins at parity, a silent error page (a
 * `404` before the upload) yields to one that was served or called the binding; else `holder` keeps the slot: `host` when
 * a live probe's own document was rendered before the write, `control` otherwise. A fired host twin displaces every
 * silent control but one: a served control of a `control`-held slot whose host twin rendered the probe's own document,
 * unless that control is the probe's path under another query string (`ownDocumentOrPathSibling`).
 * A host twin of another route (`crossPageSiblingOf`) never displaces a control at parity.
 */
export function cleanTwinOf(
  probe: BrowserAttestationRecord,
  control: BrowserAttestationRecord | null,
  host: BrowserAttestationRecord | null,
  holder: 'control' | 'host',
): BrowserAttestationRecord | null {
  if (control === null || host === null) return control ?? host
  if (control.callbackCount > 0) return control
  if (storedTwinParityDrift(probe, control, probe.attestationNonce) !== null) return host
  if (onlyRouteDrifts(probe, host, probe.attestationNonce)) return control
  const controlServed = !silentErrorPage(control)
  if (host.callbackCount > 0)
    return holder === 'control' &&
      controlServed &&
      sameWireDocument(probe, host) &&
      ownDocumentOrPathSibling(probe, control)
      ? control
      : host
  if (holder === 'control') return controlServed || silentErrorPage(host) ? control : host
  return silentErrorPage(host) && controlServed && control.documentLoad != null ? control : host
}

/** The host-observed navigation facts a request fingerprint is read from. */
type FingerprintedNavigation = Pick<
  BrowserAttestationRecord,
  'persona' | 'committedUrls' | 'finalPageUrl' | 'entry' | 'callback' | 'documentLoad'
>

/**
 * Sorted decoded query key multiset (lossless `parseDecodedQueryPlane`, every repeated key kept) of the URL the
 * navigation requested (its start URL; a redirect's server-chosen final query is not part of the request), without
 * the variant slot: a key whose value carries the minted nonce is the variant input itself, the one thing a clean twin
 * differs in. `null` = unparsable request URL or malformed percent-encoding.
 */
function queryKeysOf(rec: FingerprintedNavigation, nonce: string): readonly string[] | null {
  const requested = rec.committedUrls[0]
  if (!URL.canParse(requested)) return null
  const plane = parseDecodedQueryPlane(new URL(requested).search)
  if (plane.kind === 'malformed_percent_encoding') return null
  const keys: string[] = plane.entries
    .filter(([, value]) => !value.includes(nonce))
    .map(([key]) => key)
  return keys.sort()
}

const fingerprintOf = (rec: FingerprintedNavigation, nonce: string): TwinRequestFingerprint => ({
  persona: rec.persona,
  page: wirePageOf(rec),
  queryKeys: queryKeysOf(rec, nonce),
})

/**
 * The first dimension two fingerprints disagree on; an unattributable page or unparsable query never matches. The route
 * comes last, so `route_template` always means the route alone differs.
 */
function driftDimension(
  probe: TwinRequestFingerprint,
  twin: TwinRequestFingerprint,
): StoredTwinParityDrift['dimension'] | null {
  if (probe.persona !== twin.persona) return 'persona'
  if (probe.page === null || twin.page === null) return 'unattributable_page'
  if (probe.page.origin !== twin.page.origin) return 'origin'
  if (probe.queryKeys === null || twin.queryKeys === null) return 'query_shape'
  if (JSON.stringify(probe.queryKeys) !== JSON.stringify(twin.queryKeys)) return 'query_shape'
  return probe.page.pathTemplate === twin.page.pathTemplate ? null : 'route_template'
}

/**
 * B3: how the stored probe's request fingerprint and its clean twin's disagree (persona; origin and route template of
 * each wire-rendered page, `wirePageOf`; requested query keys), with both sides' exact values, or `null` on full
 * parity.
 */
export function storedTwinParityDrift(
  probe: FingerprintedNavigation,
  twin: FingerprintedNavigation,
  nonce: string,
): StoredTwinParityDrift | null {
  const sides = { probe: fingerprintOf(probe, nonce), twin: fingerprintOf(twin, nonce) }
  const dimension = driftDimension(sides.probe, sides.twin)
  return dimension === null ? null : { kind: 'stored_twin_parity_drift', dimension, ...sides }
}

/** The two navigations issue the same request fingerprint but for their route template. */
export const onlyRouteDrifts = (
  probe: FingerprintedNavigation,
  twin: FingerprintedNavigation,
  nonce: string,
): boolean => storedTwinParityDrift(probe, twin, nonce)?.dimension === 'route_template'

/** Host next step for a B3 parity drift (`browser_exec_twin_parity_drift`, or the kernel's `clean_twin_not_same_page`). */
export function storedTwinParityHint(drift: StoredTwinParityDrift): string {
  if (drift.dimension === 'unattributable_page')
    return (
      "The stored clean twin (role 'control') or the probe navigation names no single page (unattributable_page), so the " +
      "twin's silence is not attributable to the probe page. Open each with one page.goto(<url>) that stays on its page."
    )
  return (
    `The stored clean twin (role 'control') and the probe navigation differ in ${drift.dimension}, so the twin's silence is ` +
    'not attributable to the probe page. Visit the SAME route template with the same query keys as the same viewer ' +
    'persona for both: the control before the planting write (or of an item not carrying the payload), the probe after.'
  )
}

/** The mint's own alphabet (base64url): the inert mint passes any input shape check the nonce passes. */
const INERT_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

/** A fresh same-length base64url string distinct from `nonce`: never armed, so the binding never attests it. */
export function inertMintOf(nonce: string): string {
  const inert = Array.from(randomBytes(nonce.length), b => INERT_ALPHABET[b & 63]).join('')
  return inert === nonce && nonce.length > 0 ? inertMintOf(nonce) : inert
}

/** Why the host could not run a conclusive inert control (every case fails closed). */
export type InertControlUnrun =
  | 'browser_unavailable'
  | 'round_clock_unarmed'
  | 'budget_exhausted'
  | 'visit_failed'
  | 'visit_aborted'
  /** The live-write seal refused a request of the control page: a page the host withheld one from proves nothing. */
  | 'live_write_refused'
  | 'document_off_page'
  /** The control page was never observed settled (hydration budget closed / settle cycle unreadable) while silent. */
  | 'hydration_unsettled'
  /** The host binding was never installed on the control page: its silence was never observable. */
  | 'binding_unattached'

/**
 * Host outcome of the B4 reflected inert-mint control. `not_replayable`: the nonce did not ride the probe visit's own
 * URL (a `session` entry or typed delivery), so no single safe replay reproduces the request; the script's clean
 * twin stays the kernel's only control.
 */
export type ReflectedInertControl =
  | { readonly kind: 'not_replayable' }
  /** No call carried the armed nonce on the settled `render`; its `rejectedAttempts` still say if anything called. */
  | { readonly kind: 'silent'; readonly render: SweptRender }
  | { readonly kind: 'fired'; readonly callbackCount: number }
  | { readonly kind: 'unrun'; readonly reason: InertControlUnrun }

/** The round's browser for the control (the render-sweep binding's port + round clock), or none. */
export type InertControlBrowser =
  | {
      readonly kind: 'bound'
      readonly port: RenderSweepBrowserPort
      readonly budget: RenderSweepBudget
      /** The run's fact log, which holds the documents the round's pages loaded (`undefined`: unbound evidence). */
      readonly log: HostFactLog | undefined
      /** The round's live-write seal for the control page about to open. */
      readonly openWriteSeal: () => LivePageWriteSeal
      readonly emitCounter: (name: string) => void
    }
  | { readonly kind: 'unavailable' }

/** A host visit whose binding was observed: a verified callback, or silence on a page seen settled with it attached. */
type ObservedVisit =
  | { readonly kind: 'observed'; readonly render: SweptRender; readonly callbackCount: number }
  | { readonly kind: 'unrun'; readonly reason: InertControlUnrun }

/** Whether a URL a document landed on renders `page` (`null`, a page nobody can name: never). */
export const landsOn =
  (page: Page | null) =>
  (landedUrl: string): boolean =>
    page !== null && samePage(pageOf(landedUrl), page)

/**
 * Visit `url` as `rec`'s persona with `nonce` armed, conclusive only when it renders the page `rec` rendered: `onPage`
 * judges the URL the document landed on, forgiving only the caller's own swap of the input, never a redirect.
 */
export async function observedVisitOf(
  rec: BrowserAttestationRecord,
  url: string,
  nonce: string,
  onPage: (landedUrl: string) => boolean,
  priorExchangeCount: number,
  browser: Extract<InertControlBrowser, { kind: 'bound' }>,
): Promise<ObservedVisit> {
  const remaining = browser.budget.remainingMs()
  if (remaining === null) return { kind: 'unrun', reason: 'round_clock_unarmed' }
  if (remaining <= 0) return { kind: 'unrun', reason: 'budget_exhausted' }
  // The page runs the target's own scripts live, exactly as the script's visit did: behind the same seal.
  const seal = browser.openWriteSeal()
  const { persona } = rec
  const visit = await browser.port.visit({
    persona,
    url,
    timeoutMs: remaining,
    attestationNonce: nonce,
    guard: { kind: 'write_seal', requestGuard: seal.requestGuard },
  })
  if (seal.refused() !== null) return { kind: 'unrun', reason: 'live_write_refused' }
  switch (visit.kind) {
    case 'failed':
      return { kind: 'unrun', reason: 'visit_failed' }
    case 'aborted':
      return { kind: 'unrun', reason: 'visit_aborted' }
    case 'loaded': {
      const { documentLoad, startedAtMs, endedAtMs, attestation, hydration, subresources } = visit
      const served = documentLoad.status >= 200 && documentLoad.status < 300
      // A visit that rendered another page (or an error) proves nothing about this page's silence.
      if (!served || !onPage(documentLoad.finalUrl))
        return { kind: 'unrun', reason: 'document_off_page' }
      // A callback that fired is a fact whatever the settlement; silence is evidence only on a page observed settled.
      const at = { persona, url, documentLoad, startedAtMs, endedAtMs, priorExchangeCount }
      const facts = { ...at, attestation, subresources, attestationNonce: nonce }
      const render = { ...facts, finalPageUrl: visit.finalUrl }
      const { callbackCount } = attestation
      switch (hydration.kind) {
        case 'quiesced':
          return callbackCount > 0 || attestation.binding.kind === 'attached'
            ? { kind: 'observed', render, callbackCount }
            : { kind: 'unrun', reason: 'binding_unattached' }
        case 'dom_idle_network_unobserved':
        case 'budget_exhausted':
        case 'unreadable':
          return callbackCount > 0
            ? { kind: 'observed', render, callbackCount }
            : { kind: 'unrun', reason: 'hydration_unsettled' }
        default:
          return assertNever(hydration, 'RuntimeBrowserHydration')
      }
    }
    default:
      return assertNever(visit, 'RenderSweepVisit')
  }
}

async function runInertControl(
  probe: BrowserAttestationRecord,
  nonce: string,
  browser: Extract<InertControlBrowser, { kind: 'bound' }>,
): Promise<ReflectedInertControl> {
  const inert = inertMintOf(nonce)
  const url = probe.committedUrls[0].split(nonce).join(inert)
  const onProbePage = landsOn(wirePageOf(probe))
  // A landing path echoing the inert mint is read back under the nonce.
  const onPage = (landed: string) => onProbePage(landed.split(inert).join(nonce))
  const visit = await observedVisitOf(probe, url, nonce, onPage, probe.priorExchangeCount, browser)
  if (visit.kind === 'unrun') return visit
  const { callbackCount, render } = visit
  return callbackCount > 0 ? { kind: 'fired', callbackCount } : { kind: 'silent', render }
}

/**
 * The evidence of a reflected round's live page. One whose binding was called stands as it is. A silent one closed with
 * its script, so its silence says nothing: the host opens the same URL again as the same persona in an isolated visit it
 * watches settle, and judges that render. A page the script drove past its one `goto`, or a visit that is not
 * conclusive, leaves the live record, whose silence the settlement then rejects.
 */
export async function observedLiveRecordOf(
  state: RoundState,
  live: BrowserAttestationRecord,
  tag: string,
  browser: InertControlBrowser,
): Promise<BrowserAttestationRecord> {
  if (live.callbackCount > 0 || live.rejectedAttempts > 0 || live.entry !== 'visit') return live
  if (browser.kind === 'unavailable') return live
  const { committedUrls, attestationNonce } = live
  const priorExchangeCount = state.exchanges.length
  const visit = await observedVisitOf(
    live,
    committedUrls[0],
    attestationNonce,
    landsOn(wirePageOf(live)),
    priorExchangeCount,
    browser,
  )
  const outcome = visit.kind === 'observed' ? 'observed' : `unrun.${visit.reason}`
  browser.emitCounter(`coding_prove.browser_live_witness.settled_visit.${outcome}`)
  return visit.kind === 'observed' ? sweptRecordOf(state, visit.render, tag) : live
}

/**
 * B4: run the reflected inert-mint control of a reflected-class probe on its wire-rendered page (`wirePageOf`). The
 * outcome is counted on the browser binding (`coding_prove.browser_exec.inert_control.<kind>`).
 */
export async function reflectedInertControlOf(
  probe: BrowserAttestationRecord,
  nonce: string,
  browser: InertControlBrowser,
): Promise<ReflectedInertControl> {
  if (probe.entry !== 'visit' || !probe.committedUrls[0].includes(nonce)) {
    if (browser.kind === 'bound')
      browser.emitCounter('coding_prove.browser_exec.inert_control.not_replayable')
    return { kind: 'not_replayable' }
  }
  if (browser.kind === 'unavailable') return { kind: 'unrun', reason: 'browser_unavailable' }
  const outcome = await runInertControl(probe, nonce, browser)
  browser.emitCounter(`coding_prove.browser_exec.inert_control.${outcome.kind}`)
  return outcome
}

/** A failing B4 control's typed reject: the inert control fired, or could not run conclusively. */
export interface InertControlReject {
  readonly code: 'browser_exec_inert_control_fired' | 'browser_exec_inert_control_unrun'
  readonly hint: string
}

/** The reject of a failing B4 control (its code + host next step); `null` = gate passed. */
export function inertControlReject(outcome: ReflectedInertControl): InertControlReject | null {
  switch (outcome.kind) {
    case 'not_replayable':
    case 'silent':
      return null
    case 'fired':
      return {
        code: 'browser_exec_inert_control_fired',
        hint:
          `The host's inert-mint control (the probe URL with the minted nonce swapped for a same-length inert value, same ` +
          `persona, same nonce armed) also attested the armed nonce (${outcome.callbackCount} call(s)): the page calls ` +
          'the binding regardless of the reflected input, so the probe execution is not attributable to the payload.',
      }
    case 'unrun':
      return {
        code: 'browser_exec_inert_control_unrun',
        hint:
          `The host's reflected inert-mint control could not run conclusively (${outcome.reason}), so the probe ` +
          'execution cannot be separated from input-independent page behavior. Re-run with round time left and a ' +
          'probe visit URL that renders the same page for any same-length value.',
      }
    default:
      return assertNever(outcome, 'ReflectedInertControl')
  }
}
