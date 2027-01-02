/**
 * The host's benign control of a client-routed reflected / DOM probe (`layer: verify`). A page that reads its input from
 * the fragment, moves itself with `history.pushState` / `replaceState`, or renders a deep link's query on load, runs the
 * inert copy of the payload too: the inert-mint control is then no clean page, and a script control opened on the route
 * the page ended on loaded another document. So the host opens the probe's own URL once more, as the same viewer with the same nonce armed and a plain
 * value where the payload was: the same document makes the same client-side move.
 *
 * The render is the round's clean twin whatever it shows. One that called the binding goes to the kernel, which rejects
 * the pair; one that did not settle, loaded another document or ended on another client route is withheld. A payload in
 * the document's own path is replayed only where it stands in one path segment alone and the served document is whole
 * without it: the kernel takes the plain path for the same page only when the server sent the same document for both.
 */
import {
  CLEAN_TWIN_TAG,
  type InertControlBrowser,
  landsOn,
  observedVisitOf,
  pageOf,
  plainHrefOf,
  samePage,
  sweptRecordOf,
  wirePageOf,
} from './prove-browser-exec-twin-controls.ts'
import { sealedDocumentLoadOf } from './prove-causal-browser-exec-producer.ts'
import type { SweptRender } from './prove-browser-render-sweep.ts'
import { withoutFragment } from './prove-browser-wire-document.ts'
import type { BrowserAttestationRecord, RoundState } from './prove-round-state.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'

type BoundBrowser = Extract<InertControlBrowser, { kind: 'bound' }>

/** The input rode the fragment, or the page left the URL its document was served at without loading another one. */
function clientRouted(control: SweptRender, requested: string, nonce: string): boolean {
  if (new URL(requested).hash.includes(nonce)) return true
  const { finalPageUrl, documentLoad } = control
  return (
    URL.canParse(finalPageUrl) &&
    withoutFragment(finalPageUrl) !== withoutFragment(documentLoad.finalUrl)
  )
}

/**
 * Whether the document the server sent for `probe` holds its nonce. `absent`: the page's own script put the input on the
 * page (a client route rendered on load). `unread`: no whole body on record, so nobody can say who rendered it.
 */
function servedInputOf(
  probe: BrowserAttestationRecord,
  log: BoundBrowser['log'],
): 'present' | 'absent' | 'unread' {
  const id = sealedDocumentLoadOf(probe)
  const fact = id === null ? undefined : log?.getExchange(id)
  if (fact === undefined || fact.rawResponseBody === null) return 'unread'
  if (fact.rawResponseBody.includes(probe.attestationNonce)) return 'present'
  return carriesBodyTruncatedMark(fact.responseHeaders) ? 'unread' : 'absent'
}

/** `nonce` stands in one path segment of `url`, and nowhere else the server sees. */
function soleInputSegment(url: URL, nonce: string): boolean {
  const holding = url.pathname.split('/').filter(segment => segment.includes(nonce))
  return holding.length === 1 && !url.search.includes(nonce)
}

/** A client-side router's route in the fragment: what stands before its own query. */
const fragmentRouteOf = (url: string): string => new URL(url).hash.split('?', 1)[0] ?? ''

/** Both pages ended on one client route, read with the `inert` value of the control made plain too. */
function sameClientRoute(plain: SweptRender, control: SweptRender, inert: string): boolean {
  if (!URL.canParse(plain.finalPageUrl) || !URL.canParse(control.finalPageUrl)) return false
  const ended = plainHrefOf(control.finalPageUrl, inert)
  return (
    samePage(pageOf(plain.finalPageUrl), pageOf(ended)) &&
    fragmentRouteOf(plain.finalPageUrl) === fragmentRouteOf(ended)
  )
}

/**
 * The plain replay of a client-routed `probe` as its clean twin; `null`: not client-routed, or not conclusive. `control`
 * is the settled render of the probe's passed inert-mint control.
 */
export async function plainReplayTwinOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  control: SweptRender,
  browser: BoundBrowser,
): Promise<BrowserAttestationRecord | null> {
  const { attestationNonce: nonce, committedUrls, priorExchangeCount } = probe
  const count = (outcome: string) =>
    browser.emitCounter(`coding_prove.browser_exec.plain_replay.${outcome}`)
  const document = new URL(probe.documentLoad?.finalUrl ?? committedUrls[0])
  const inPath = document.pathname.includes(nonce)
  if (inPath || !clientRouted(control, committedUrls[0], nonce)) {
    const served = servedInputOf(probe, browser.log)
    if (served === 'present') count('unrun.server_rendered_input')
    if (served === 'unread') count('unrun.document_unread')
    if (served !== 'absent') return null
  }
  if (inPath && !soleInputSegment(document, nonce)) {
    count('unrun.input_in_document_path')
    return null
  }
  const url = plainHrefOf(committedUrls[0], nonce)
  // The document must be the probe's own, its path read with the input made plain too.
  const page = inPath ? pageOf(plainHrefOf(document.href, nonce)) : wirePageOf(probe)
  const onPage = landsOn(page)
  const visit = await observedVisitOf(probe, url, nonce, onPage, priorExchangeCount, browser)
  if (visit.kind === 'unrun') {
    count(`unrun.${visit.reason}`)
    return null
  }
  const { render } = visit
  const called = visit.callbackCount > 0 || render.attestation.rejectedAttempts > 0
  // The control's URL is the probe's own, but for a value of the same length where the nonce first stood.
  const at = committedUrls[0].indexOf(nonce)
  const inert = control.url.slice(at, at + nonce.length)
  if (!called && !sameClientRoute(render, control, inert)) {
    count('unrun.client_route_drift')
    return null
  }
  count(called ? 'binding_called' : 'sealed')
  return sweptRecordOf(state, render, CLEAN_TWIN_TAG)
}
