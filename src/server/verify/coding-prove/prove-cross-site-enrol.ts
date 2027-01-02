/**
 * Mode 2 CDP ledger enrolment (`layer: verify`): the target-origin wire exchanges Chromium itself sent from a
 * `kovo.crossSite` page opened inside a `kovo.diff` phase join the round's exchange ledger (`state.exchanges`), so the
 * round transcript (timeline, rejection exchange ids, auto-infer views) shows what the cross-site page put on the
 * target's wire, not only the host's own readbacks.
 *
 * Only a lossless, operation-bearing, target-origin exchange is committed; everything else is counted, never committed:
 *   - an exchange whose URL origin is not the round's target origin (the virtual cross-site origin `xs.origin` serving
 *     the page itself, a third party) stays out: the ledger is the target's wire;
 *   - a static sub-resource (a bundle file, or an image / media file served as is) stays out, exactly as the Mode 1
 *     page ledger keeps it out (`BrowserResourceSurface`); an image or media a route produced is
 *     committed in an explore round only;
 *   - an unsealed CDP record, a truncated header plane or request entity, or a query with a repeated key (no
 *     single-value projection) stays out: the ledger never holds a guessed fact. An unread response entity (a redirect
 *     hop's, never delivered; an unreadable or over-ceiling body) is committed body-less under the ledger's one
 *     truncation mark (`x-kovo-truncated`), so every body reader fails closed on it.
 *
 * Honest provenance (G1 / G4): a CDP observation is not a broker exchange. It carries no broker-attested principal,
 * so its actor is the page's own browser context (`cross-site-context:<browserContextId>`), never a configured persona
 * and never the anonymous alias (Chromium, not the host, decided which cookies rode; the context may even have picked
 * up a session mid-page): tenant, role and credential fingerprint are `null`, and no `usedHandles` are attributed (no
 * canary attribution). It is tagged `crossSiteCdp`, so no untagged-script reader picks it up and `kovo.bind` refuses
 * to put it in any slot. It gets the round's next `seq` (its ledger commit position) but NO host order stamp and no
 * host-clock span stamp: the host never dispatched it, so every host-order or bracketing reader treats it as
 * unordered (fail closed). It never fires the round's jar-rotation listeners (its `Set-Cookie` rotated Chromium's
 * isolated context jar, never the round jar), and never re-enters `kovo.crossSite`'s own recording (the browser-stack
 * settlement still reads the sealed `CrossSiteWireExchange` facts verbatim from the page session).
 *
 * It does not join the phase's `ExchangeScope`: that scope feeds `kovo.diff`'s causal slot attribution, and a CDP
 * observation never stands in for a slot.
 */
import type { CrossSiteWireExchange } from '../../core/ports/browser-witness.ts'
import { BROKER_CUT_MARK_HEADER } from '../../core/http/stream-horizon.ts'
import {
  answeredSurfaceOf,
  carriesOperation,
} from '../../boundary/browser/wire-tap-resource-types.ts'
import type { CrossSitePageRecord } from './prove-cross-site-round-records.ts'
import { queryPairsOf } from './prove-exchange-views.ts'
import { CROSS_SITE_CDP_TAG } from './prove-explicit-binding-keys.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import { recordForkScope } from './prove-fork-universe.ts'
import { UNREAD_FORK_SESSION } from './prove-fork-round-ledger.ts'
import { assertNoWithheldPageHop } from './prove-live-page-write-seal.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { commitRoundExchange } from './prove-round-exchange-ledger.ts'
import { scrubMintedSecretsFromBody, type RoundState } from './prove-round-state.ts'
import { parseStructuredProveResponse } from './prove-sandbox-api.ts'

/** Counter: one target-origin Mode 2 CDP exchange committed into the round ledger. */
const ENROLLED = 'coding_prove.cross_site_cdp.enrolled'
/** Counter prefix: a CDP exchange kept out of the round ledger, by reason (truncation / exclusion telemetry). */
const SKIPPED = 'coding_prove.cross_site_cdp.skipped'
/** Counter: one hop the page's CDP witness sealed complete and lossless (any origin, enrolled or not). */
const HOP_SEALED = 'browser.witness.cdp_hop_sealed'
/** Counter prefix: a page whose wire log dropped a request or never witnessed a popup or frame. */
const WIRE_LOG_GAP = 'browser.witness.wire_log'
/** Pages already enrolled (weak: dropped with the page record at round teardown). */
const ENROLLED_PAGES = new WeakSet<CrossSitePageRecord>()

/** Why a CDP exchange stays out of the round ledger. */
type EnrolSkip =
  | 'foreign_origin'
  | 'static_resource'
  | 'proof_media'
  | 'unsealed'
  | 'truncated_plane'
  | 'repeated_query_key'

/** The actor of a CDP-observed exchange: its own browser context (never a persona, never the anonymous alias). */
export const crossSiteContextActor = (browserContextId: string): string =>
  `cross-site-context:${browserContextId}`

/** One header plane folded to the ledger's single-value record (repeated names joined; `Set-Cookie` by newline). */
export function foldedLinesOf(lines: readonly { readonly name: string; readonly value: string }[]) {
  const folded = new Map<string, string>()
  for (const { name, value } of lines) {
    const key = name.toLowerCase()
    const prev = folded.get(key)
    folded.set(
      key,
      prev === undefined ? value : `${prev}${key === 'set-cookie' ? '\n' : ', '}${value}`,
    )
  }
  return Object.fromEntries(folded)
}

type Enrolable =
  | { readonly kind: 'skip'; readonly why: EnrolSkip }
  | {
      readonly kind: 'enrol'
      readonly url: URL
      readonly query: Readonly<Record<string, string>>
      readonly requestLines: readonly { readonly name: string; readonly value: string }[]
      readonly responseLines: readonly { readonly name: string; readonly value: string }[]
      readonly requestText: string
      /** `null`: the entity Chromium delivered is unread (a redirect hop's, an unreadable or over-ceiling body). */
      readonly responseText: string | null
    }

function enrolableOf(
  ex: CrossSiteWireExchange,
  targetOrigin: string,
  isExplore: boolean,
): Enrolable {
  const url = URL.parse(ex.url)
  if (url === null || url.origin !== targetOrigin) return { kind: 'skip', why: 'foreign_origin' }
  const answered = ex.responseHeaders.kind === 'lossless' ? ex.responseHeaders.lines : []
  const surface = answeredSurfaceOf(ex.resourceType, url, foldedLinesOf(answered))
  if (!carriesOperation(surface)) return { kind: 'skip', why: 'static_resource' }
  if (surface.kind === 'dynamic_media' && !isExplore) return { kind: 'skip', why: 'proof_media' }
  if (!ex.sealed) return { kind: 'skip', why: 'unsealed' }
  const [reqH, reqE, resH, resE] = [
    ex.requestHeaders,
    ex.requestEntity,
    ex.responseHeaders,
    ex.responseEntity,
  ]
  if (reqH.kind !== 'lossless' || reqE.kind !== 'lossless')
    return { kind: 'skip', why: 'truncated_plane' }
  if (resH.kind !== 'lossless') return { kind: 'skip', why: 'truncated_plane' }
  const pairs = queryPairsOf(url)
  if (new Set(pairs.map(([k]) => k)).size !== pairs.length)
    return { kind: 'skip', why: 'repeated_query_key' }
  return {
    kind: 'enrol',
    url,
    query: Object.fromEntries(pairs),
    requestLines: reqH.lines,
    responseLines: resH.lines,
    requestText: reqE.text,
    responseText: resE.kind === 'lossless' ? resE.text : null,
  }
}

/**
 * Commit the target-origin CDP exchanges of `pages` (each page's session closed first, so every in-flight record is
 * drained and sealed) into the round ledger; see the module doc. Each page is enrolled once per round.
 */
export async function enrolCrossSitePageExchanges(
  core: ProveHostCore,
  state: RoundState,
  pages: readonly CrossSitePageRecord[],
): Promise<void> {
  const mask = (text: string): string => scrubMintedSecretsFromBody(text, state)
  for (const page of pages) {
    if (ENROLLED_PAGES.has(page)) continue
    ENROLLED_PAGES.add(page)
    await page.session.close()
    assertNoWithheldPageHop(state)
    const actor = crossSiteContextActor(page.session.browserContextId)
    const log = page.session.wireLog()
    if (log.kind !== 'lossless') core.onCounter?.(`${WIRE_LOG_GAP}.${log.kind}`)
    for (const { exchange } of log.exchanges) {
      if (exchange.sealed) core.onCounter?.(HOP_SEALED)
      const e = enrolableOf(exchange, page.targetOrigin, state.explore)
      if (e.kind === 'skip') {
        core.onCounter?.(`${SKIPPED}.${e.why}`)
        continue
      }
      const requestHeaders = foldedLinesOf(e.requestLines)
      // An unread entity is the ledger's one truncation mark (every body reader fails closed), never a guessed text.
      const responseHeaders =
        e.responseText === null
          ? { ...foldedLinesOf(e.responseLines), [BROKER_CUT_MARK_HEADER]: '1' }
          : foldedLinesOf(e.responseLines)
      const responseBody = e.responseText ?? ''
      const body = e.requestText === '' ? undefined : e.requestText
      const recorded = commitRoundExchange(core, state, {
        channel: 'cdp_observed',
        build: stamp => ({
          ...stamp,
          origin: e.url.origin,
          method: exchange.method,
          path: e.url.pathname,
          pathAndQuery: `${e.url.pathname}${e.url.search}`,
          query: e.query,
          rawRequestUrl: mask(e.url.href),
          rawRequestHeaders: Object.fromEntries(
            Object.entries(requestHeaders).map(([k, v]) => [k, mask(v)]),
          ),
          rawRequestBody: body === undefined ? undefined : mask(body),
          requestHeaders,
          requestBody: body,
          requestJson: tryParseJson(body),
          status: exchange.status,
          responseHeaders,
          responseBody,
          responseJson:
            e.responseText === null
              ? undefined
              : parseStructuredProveResponse(responseBody, responseHeaders),
          actorPersona: actor,
          actorTenant: null,
          actorRole: null,
          credentialFingerprint: null,
          roleTag: CROSS_SITE_CDP_TAG,
          usedHandles: [],
        }),
      })
      recordForkScope(state, recorded.exchangeId, page, UNREAD_FORK_SESSION)
      core.onCounter?.(ENROLLED)
    }
  }
}
