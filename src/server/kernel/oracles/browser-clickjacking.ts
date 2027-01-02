/**
 * `browser_clickjacking` oracle (pure, sync, fail-closed; CWE-1021): a cross-site page framed the target document and
 * ONE trusted click inside that frame changed principal_b's protected state, while the same framed click from an
 * unauthenticated context changed nothing.
 *
 * Confirms only from host-sealed browser-stack facts (`browser-stack-custody.ts`):
 *   - framing: the sealed CDP record of the framed document load (`framedDocumentCdp`) is a 2xx of the target origin,
 *     loaded into `childFrameId` with exactly one `Sec-Fetch-Site: cross-site` and one `Sec-Fetch-Dest: iframe` request
 *     line; the embedder is provably cross-site (`schemeful-site.ts`) and the response's lossless CSP-over-XFO policy
 *     admits it (`frame-ancestors-policy.ts`), so a `'self'` / `'none'` / `DENY` / `SAMEORIGIN` target never confirms;
 *   - two-stage OOPIF hit test: the top-level hit is the iframe owner whose content frame is `childFrameId`, the
 *     child-frame hit is the protected control, and the control renders (`controlComputed.opacity > 0`); the iframe's
 *     own opacity is unrestricted (a transparent overlay is the contract violation);
 *   - strict causal host order `beforeReadback < framedDocument < preClickStabilityReadback < click < clickActionCdp <
 *     afterReadback`; the click lands as a user gesture in `childFrameId`, exactly one click was dispatched in the
 *     context, no dialog opened, and the child frame survived from before to after the click with no top-level
 *     (frame-busting) navigation of the embedder (no dwell time is imposed);
 *   - state change: the stability readback equals the before readback and the after readback differs;
 *   - context: principal_b's context is host-attested authenticated, and each arm's framed document and click were recorded
 *     in that arm's own browser context;
 *   - negative control `unauthFramedTwin` (host-ordered wholly before principal_b's window): a distinct unauthenticated context's framed, trusted, single click leaves
 *     the protected state unchanged, starting from principal_b's own pre-state (equal `beforeReadback` digests: on
 *     another one it may only re-apply an already-set value). A missing twin fails closed. The twin is bound to
 *     principal_b's click: it framed the identical target document URL and its host-recorded `actionSite` (embedder
 *     document URL, dispatched point, canonical action transcript) equals principal_b's, so a control that framed or
 *     clicked anything else (a decoy document, another control, a different embedder page) never vouches for a public
 *     action;
 *   - a page behind a sign-in wall never loads for the twin, so there is nothing to click (`document_refused`): the
 *     server answered the twin's credential-free, cross-site iframe load of the identical URL with `401` / `403` or a
 *     redirect to sign in (`redirect-away-target.ts`; never one from or to the root path, or one that keeps the last
 *     path segment: each may be a locale or mount bounce of the same public page), the twin context dispatched zero
 *     inputs, and the protected state stayed unchanged around it.
 */
import { normRedirectPath } from '../../core/http/canonical-path-redirect.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import {
  disjointBrowserContexts,
  httpUrlOf,
  isCount,
  isRecord,
  singleHeaderIs,
  strictHostChain,
  type ChainLink,
  type HostSpanRecord,
  type RecordedHeaders,
} from '../support/browser-stack-custody.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { framingDecision } from '../support/frame-ancestors-policy.ts'
import { redirectAwayTarget, redirectHop } from '../support/redirect-away-target.ts'
import { exchangeAuthHeaderPredicate } from '../support/request-credentials.ts'
import { compareSchemefulSite } from '../support/schemeful-site.ts'
import { foldStatus } from '../support/typed-outcome.ts'

/** Sealed CDP record of one framed document load (`Network.requestWillBeSent` / `responseReceived`). */
export interface SealedFramedDocument {
  readonly sealed: boolean
  readonly browserContextId: string
  readonly frameId: string
  readonly url: string
  readonly status: number
  readonly requestHeaders: RecordedHeaders
  readonly responseHeaders: RecordedHeaders
  readonly hostSpan: HostSpanRecord
}

/** Host readback of the protected state (digest of the lossless readback body). */
export interface ProtectedStateReadback {
  readonly lossless: boolean
  readonly stateDigest: string
  readonly hostSpan: HostSpanRecord
}

/** Two-stage OOPIF hit test at the click point (`DOM.getNodeForLocation` in the top frame, then the child frame). */
export interface OopifHitTest {
  readonly top: {
    readonly hitNodeId: number
    readonly iframeOwnerNodeId: number
    readonly contentFrameId: string
  }
  readonly child: {
    readonly frameId: string
    readonly hitNodeId: number
    readonly controlNodeId: number
  }
  readonly controlComputed: { readonly opacity: number }
}

/** Host-dispatched click (`Input.dispatchMouseEvent`) and the context's dispatched-click total. */
export interface DispatchedClick {
  readonly dispatchedClicksInContext: number
  readonly hostSpan: HostSpanRecord
}

/** Sealed CDP record of the click's activation (`hasUserGesture`, receiving frame). */
export interface SealedClickAction {
  readonly sealed: boolean
  readonly browserContextId: string
  readonly hasUserGesture: boolean
  readonly frameId: string
  readonly hostSpan: HostSpanRecord
}

/** Child-frame survival across the click (`Page.frameDetached` / top-level `Page.frameNavigated`). */
export interface FrameSurvival {
  readonly preClickAttachedFrameId: string | null
  readonly postClickAttachedFrameId: string | null
  readonly embedderTopLevelNavigations: number
}

/**
 * Host custody of how an arm's one click was driven: the top-level embedder document at dispatch
 * (`Page.getFrameTree`), the host-dispatched viewport point (`Input.dispatchMouseEvent`), and the arm's canonical
 * action transcript (every script action path, e.g. `page >> frameLocator("iframe") >> getByRole(...)` + `click`).
 */
export interface SealedActionSite {
  readonly sealed: boolean
  readonly embedderUrl: string
  readonly point: { readonly x: number; readonly y: number }
  readonly actionTranscript: readonly string[]
}

interface UnauthTwinContext {
  readonly browserContextId: string
  readonly authenticated: boolean
  readonly framedDocumentCdp: SealedFramedDocument
  readonly dispatchedClicksInContext: number
  readonly beforeReadback: ProtectedStateReadback
  readonly afterReadback: ProtectedStateReadback
}

/**
 * The negative control from a distinct context with no credential material: the same framed click, or the server's own
 * refusal to serve the framed document to it. A record made before the tag existed is a `clicked` one.
 */
export type UnauthFramedTwin =
  | (UnauthTwinContext & {
      readonly kind: 'clicked'
      readonly actionSite: SealedActionSite
      readonly clickActionCdp: SealedClickAction
    })
  | (UnauthTwinContext & { readonly kind: 'document_refused' })

export interface BrowserClickjackingInput {
  readonly targetOrigin: string
  readonly embedderOrigin: string
  readonly browserContextId: string
  /** Host attestation that principal_b's context holds a signed-in session. */
  readonly targetAuthenticated: boolean
  readonly childFrameId: string
  readonly beforeReadback: ProtectedStateReadback
  readonly framedDocumentCdp: SealedFramedDocument
  readonly preClickStabilityReadback: ProtectedStateReadback
  readonly hitTest: OopifHitTest
  readonly click: DispatchedClick
  readonly clickActionCdp: SealedClickAction
  readonly actionSite: SealedActionSite
  readonly afterReadback: ProtectedStateReadback
  readonly dialogEventsCount: number
  readonly frameSurvival: FrameSurvival
  readonly unauthFramedTwin: UnauthFramedTwin | null
}

export type BrowserClickjackingReasonCode =
  | 'confirmed'
  | 'clickjacking_malformed_input'
  | 'clickjacking_embedder_not_cross_site'
  | 'clickjacking_framed_document_unsealed'
  | 'clickjacking_framed_document_not_cross_site_iframe'
  | 'clickjacking_framing_refused'
  | 'clickjacking_hit_test_miss'
  | 'clickjacking_control_invisible'
  | 'clickjacking_host_order_broken'
  | 'clickjacking_click_not_trusted_in_frame'
  | 'clickjacking_click_count'
  | 'clickjacking_dialog_event'
  | 'clickjacking_frame_not_survived'
  | 'clickjacking_no_state_change'
  | 'clickjacking_missing_unauth_twin'
  | 'clickjacking_unauth_twin_invalid'
  | 'clickjacking_unauth_twin_changed_state'

/** Type-only: the reject codes `leads/reject-codes/browser-clickjacking.ts` must classify (it fails `tsc` on a gap). */
export type BrowserClickjackingRejectCode = Exclude<BrowserClickjackingReasonCode, 'confirmed'>

export interface BrowserClickjackingVerdict {
  readonly oracle: 'browser_clickjacking'
  readonly confirmed: boolean
  readonly reasonCode: BrowserClickjackingReasonCode
  readonly reason: string
}

const reject = (
  reasonCode: BrowserClickjackingReasonCode,
  reason: string,
): BrowserClickjackingVerdict => ({
  oracle: 'browser_clickjacking',
  confirmed: false,
  reasonCode,
  reason,
})

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0

const readbackOk = (r: unknown): r is ProtectedStateReadback =>
  isRecord(r) && r.lossless === true && nonEmpty(r.stateDigest)

const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)

const actionSiteOk = (s: unknown): s is SealedActionSite =>
  isRecord(s) &&
  s.sealed === true &&
  httpUrlOf(s.embedderUrl) !== null &&
  isRecord(s.point) &&
  finite(s.point.x) &&
  finite(s.point.y) &&
  Array.isArray(s.actionTranscript) &&
  s.actionTranscript.length > 0 &&
  s.actionTranscript.every(nonEmpty)

/** Same embedder document, same dispatched point, and the identical ordered action transcript. */
const sameActionSite = (a: SealedActionSite, b: SealedActionSite): boolean =>
  a.embedderUrl === b.embedderUrl &&
  a.point.x === b.point.x &&
  a.point.y === b.point.y &&
  a.actionTranscript.length === b.actionTranscript.length &&
  a.actionTranscript.every((entry, i) => entry === b.actionTranscript[i])

/** Sealed answer to a framed load of the target origin into `frameId`, sent as a cross-site iframe navigation. */
function framedLoadIssue(
  doc: SealedFramedDocument,
  targetOrigin: string,
  contextId: string,
  frameId: string,
  answered: (status: number) => boolean,
  want: string,
): [BrowserClickjackingReasonCode, string] | null {
  if (
    !isRecord(doc) ||
    doc.sealed !== true ||
    doc.frameId !== frameId ||
    doc.browserContextId !== contextId
  ) {
    return [
      'clickjacking_framed_document_unsealed',
      'no sealed framed-document load into the clicked child frame of its browser context',
    ]
  }
  const url = httpUrlOf(doc.url)
  if (
    url === null ||
    !bindEvidence([{ dimension: 'origin', claim: targetOrigin, citation: url.origin }]).bound ||
    typeof doc.status !== 'number' ||
    !answered(doc.status)
  ) {
    return [
      'clickjacking_framed_document_unsealed',
      `framed document is not a ${want} of the target origin`,
    ]
  }
  const crossSiteIframe =
    singleHeaderIs(doc.requestHeaders, 'sec-fetch-site', 'cross-site') &&
    singleHeaderIs(doc.requestHeaders, 'sec-fetch-dest', 'iframe')
  if (!crossSiteIframe) {
    return [
      'clickjacking_framed_document_not_cross_site_iframe',
      'framed document request lacks exactly one Sec-Fetch-Site: cross-site and Sec-Fetch-Dest: iframe line',
    ]
  }
  return null
}

/** Sealed 2xx framed load ({@link framedLoadIssue}): the only document a click can land in. */
const framedDocumentIssue = (
  doc: SealedFramedDocument,
  targetOrigin: string,
  contextId: string,
  frameId: string,
) => framedLoadIssue(doc, targetOrigin, contextId, frameId, isHttp2xx, '2xx load')

/** Sealed activation of the click: a user gesture received by `frameId` of browser context `contextId`. */
const trustedClickIn = (action: SealedClickAction, contextId: string, frameId: string): boolean =>
  isRecord(action) &&
  action.sealed === true &&
  action.browserContextId === contextId &&
  action.hasUserGesture === true &&
  action.frameId === frameId

/** The kernel's credential-header vocabulary (no attestation on a browser load: forwarding set + floor). */
const isCredentialHeader = exchangeAuthHeaderPredicate({ attestedAuthHeaders: [] })

/** Every header line of a lossless request record names no credential header. */
const credentialFree = (doc: SealedFramedDocument): boolean =>
  doc.requestHeaders.kind === 'lossless' &&
  doc.requestHeaders.lines.every(l => !isCredentialHeader(l.name.trim().toLowerCase()))

/** Folded last path segment (`''` for the root path): what a locale or mount prefix change leaves in place. */
const lastSegment = (url: URL): string => {
  const path = normRedirectPath(url.pathname)
  return path.slice(path.lastIndexOf('/') + 1)
}

/**
 * The server's own decision not to serve the document: `401` / `403`, or one redirect to sign in. A redirect
 * from or to the root path (`/` -> `/en`, `/en` -> `/`), or one that keeps the last segment (a prefix added, dropped or
 * swapped: `/en/pricing` -> `/fr/pricing`), may re-serve the same public page: it stays inconclusive.
 */
function documentRefused(doc: SealedFramedDocument, targetOrigin: string): boolean {
  const outcome = foldStatus(doc.status).kind
  if (outcome === 'unauthenticated' || outcome === 'forbidden') return true
  const url = httpUrlOf(doc.url)
  const hop = redirectHop(doc)
  if (url === null || hop === null) return false
  const asked = lastSegment(url)
  const landed = lastSegment(hop.target)
  if (asked === '' || landed === '' || landed === asked) return false
  return redirectAwayTarget(hop, doc, targetOrigin)
}

/** The twin's own evidence that its framed load was refused and nothing was done in its context. */
function refusedTwinIssue(
  input: BrowserClickjackingInput,
  twin: Extract<UnauthFramedTwin, { readonly kind: 'document_refused' }>,
): string | null {
  const doc = twin.framedDocumentCdp
  if (!isRecord(doc) || !nonEmpty(doc.frameId)) return 'twin has no sealed framed-document answer'
  const refused = (status: number): boolean => !isHttp2xx(status)
  const load = framedLoadIssue(
    doc,
    input.targetOrigin,
    twin.browserContextId,
    doc.frameId,
    refused,
    'refused load',
  )
  if (load !== null) return `twin: ${load[1]}`
  if (!credentialFree(doc))
    return 'twin framed load carried a credential header (or its request headers are truncated)'
  if (!documentRefused(doc, input.targetOrigin))
    return (
      'twin framed load was not refused (401, 403 or a redirect to sign in; ' +
      'a redirect from or to the root path, or to the same last path segment, may re-serve the same page)'
    )
  // Any input at all may have caused (or hidden) an effect the refused document could not.
  return isCount(twin.dispatchedClicksInContext) && twin.dispatchedClicksInContext === 0
    ? null
    : 'twin context dispatched an input although its framed document was refused'
}

/** The twin's own evidence that it repeated the victim's one framed click. */
function clickedTwinIssue(
  input: BrowserClickjackingInput,
  twin: Extract<UnauthFramedTwin, { readonly kind: 'clicked' }>,
): string | null {
  const { framedDocumentCdp: doc, browserContextId: context } = twin
  const twinFrame = isRecord(twin.clickActionCdp) ? twin.clickActionCdp.frameId : null
  if (
    !nonEmpty(twinFrame) ||
    framedDocumentIssue(doc, input.targetOrigin, context, twinFrame) !== null
  ) {
    return (
      'twin has no sealed cross-site framed load of the target into its clicked frame ' +
      '(when the target refuses the document to a signed-out visitor, the control only opens the page and clicks nothing)'
    )
  }
  if (!trustedClickIn(twin.clickActionCdp, context, twinFrame))
    return 'twin click is not a trusted gesture in its frame'
  if (twin.dispatchedClicksInContext !== 1) return 'twin context did not dispatch exactly one click'
  return null
}

function twinIssue(
  input: BrowserClickjackingInput,
  twin: UnauthFramedTwin,
  targetLinks: readonly ChainLink[],
): string | null {
  if (!disjointBrowserContexts([input.browserContextId, twin.browserContextId])) {
    return 'twin shares the victim browser context'
  }
  if (twin.authenticated !== false) return 'twin context is not host-attested unauthenticated'
  const own =
    twin.kind === 'document_refused' ? refusedTwinIssue(input, twin) : clickedTwinIssue(input, twin)
  if (own !== null) return own
  if (twin.framedDocumentCdp.url !== input.framedDocumentCdp.url)
    return 'twin framed a different target document URL than the victim'
  if (twin.kind === 'clicked') {
    if (!actionSiteOk(input.actionSite) || !actionSiteOk(twin.actionSite))
      return 'victim or twin action site (embedder document, click point, action transcript) is not host-recorded'
    if (!sameActionSite(input.actionSite, twin.actionSite))
      return "twin did not repeat the victim's click (embedder document, click point or action transcript differs)"
  }
  if (!readbackOk(twin.beforeReadback) || !readbackOk(twin.afterReadback))
    return 'twin readbacks are not lossless'
  const twinLinks: ChainLink[] = [
    { label: 'twin beforeReadback', hostSpan: twin.beforeReadback.hostSpan },
    { label: 'twin framedDocument', hostSpan: twin.framedDocumentCdp.hostSpan },
    ...(twin.kind === 'clicked'
      ? [{ label: 'twin clickActionCdp', hostSpan: twin.clickActionCdp.hostSpan }]
      : []),
    { label: 'twin afterReadback', hostSpan: twin.afterReadback.hostSpan },
  ]
  const order = strictHostChain(twinLinks)
  if (!order.ok) return order.reason
  // Overlapping arms share one server state: what one arm did could then be read, or hidden, by the other.
  return strictHostChain([...twinLinks, ...targetLinks]).ok
    ? null
    : "twin is not host-ordered wholly before the victim's readback window (run kovo.control before kovo.probe)"
}

/** The recorded twin with its arm decided (`null`: absent, or an arm this kernel does not know). */
function twinOf(twin: UnauthFramedTwin | null): UnauthFramedTwin | null {
  if (!isRecord(twin)) return null
  // Every record made before the tag existed was built for the `clicked` arm, whose gates all still apply to it.
  if (twin.kind === undefined)
    return { ...(twin as Extract<UnauthFramedTwin, { kind: 'clicked' }>), kind: 'clicked' }
  return twin.kind === 'clicked' || twin.kind === 'document_refused' ? twin : null
}

/** Evaluate one recorded framed-click attempt; every gate fails closed. */
export function evaluateBrowserClickjacking(
  input: BrowserClickjackingInput,
): BrowserClickjackingVerdict {
  if (!isRecord(input) || !nonEmpty(input.childFrameId) || !nonEmpty(input.browserContextId)) {
    return reject(
      'clickjacking_malformed_input',
      'input lacks the clicked child frame or browser context',
    )
  }
  const { childFrameId, browserContextId } = input
  if (input.targetAuthenticated !== true) {
    return reject(
      'clickjacking_malformed_input',
      'the clicked context is not host-attested signed in (no victim authority to ride)',
    )
  }
  const target = httpUrlOf(input.targetOrigin)
  if (target === null || target.origin !== input.targetOrigin) {
    return reject(
      'clickjacking_malformed_input',
      'target origin is not a serialised http(s) origin',
    )
  }
  const site = compareSchemefulSite(input.embedderOrigin, input.targetOrigin)
  if (site.kind !== 'cross-site') {
    const why = site.kind === 'indeterminate' ? site.reason : site.kind
    return reject(
      'clickjacking_embedder_not_cross_site',
      `embedder is not provably cross-site (${why})`,
    )
  }
  const doc = framedDocumentIssue(
    input.framedDocumentCdp,
    input.targetOrigin,
    browserContextId,
    childFrameId,
  )
  if (doc !== null) return reject(doc[0], doc[1])
  const framing = framingDecision(input.framedDocumentCdp.responseHeaders, input.embedderOrigin)
  if (framing.kind !== 'frameable') return reject('clickjacking_framing_refused', framing.reason)

  const hit = input.hitTest
  const hitOk =
    isRecord(hit) &&
    isRecord(hit.top) &&
    isRecord(hit.child) &&
    hit.top.hitNodeId === hit.top.iframeOwnerNodeId &&
    hit.top.contentFrameId === childFrameId &&
    hit.child.frameId === childFrameId &&
    hit.child.hitNodeId === hit.child.controlNodeId
  if (!hitOk) {
    return reject(
      'clickjacking_hit_test_miss',
      'click point does not hit the iframe owner and then the control',
    )
  }
  const opacity = isRecord(hit.controlComputed) ? hit.controlComputed.opacity : Number.NaN
  if (!(Number.isFinite(opacity) && opacity > 0 && opacity <= 1)) {
    return reject(
      'clickjacking_control_invisible',
      'protected control is not rendered (computed opacity 0)',
    )
  }

  const readbacks = [input.beforeReadback, input.preClickStabilityReadback, input.afterReadback]
  if (!readbacks.every(readbackOk) || !isRecord(input.click) || !isRecord(input.clickActionCdp)) {
    return reject(
      'clickjacking_malformed_input',
      'a readback is not lossless or a click witness is missing',
    )
  }
  const targetLinks: ChainLink[] = [
    { label: 'beforeReadback', hostSpan: input.beforeReadback.hostSpan },
    { label: 'framedDocument', hostSpan: input.framedDocumentCdp.hostSpan },
    { label: 'preClickStabilityReadback', hostSpan: input.preClickStabilityReadback.hostSpan },
    { label: 'click', hostSpan: input.click.hostSpan },
    { label: 'clickActionCdp', hostSpan: input.clickActionCdp.hostSpan },
    { label: 'afterReadback', hostSpan: input.afterReadback.hostSpan },
  ]
  const order = strictHostChain(targetLinks)
  if (!order.ok) return reject('clickjacking_host_order_broken', order.reason)
  if (!trustedClickIn(input.clickActionCdp, browserContextId, childFrameId)) {
    return reject(
      'clickjacking_click_not_trusted_in_frame',
      'click activation is not a sealed user gesture received by the framed child of its context',
    )
  }
  if (input.click.dispatchedClicksInContext !== 1) {
    return reject('clickjacking_click_count', 'the context did not dispatch exactly one click')
  }
  if (!isCount(input.dialogEventsCount) || input.dialogEventsCount !== 0) {
    return reject(
      'clickjacking_dialog_event',
      'a dialog opened (or the dialog count is unreadable)',
    )
  }
  const fs = input.frameSurvival
  const survived =
    isRecord(fs) &&
    fs.preClickAttachedFrameId === childFrameId &&
    fs.postClickAttachedFrameId === childFrameId &&
    fs.embedderTopLevelNavigations === 0
  if (!survived) {
    return reject(
      'clickjacking_frame_not_survived',
      'child frame detached or the embedder navigated (frame bust)',
    )
  }
  const before = input.beforeReadback.stateDigest
  const stable = input.preClickStabilityReadback.stateDigest
  if (stable !== before || input.afterReadback.stateDigest === stable) {
    return reject(
      'clickjacking_no_state_change',
      'protected state drifted before the click or did not change after',
    )
  }

  const twin = twinOf(input.unauthFramedTwin)
  if (twin === null) {
    return reject(
      'clickjacking_missing_unauth_twin',
      'no unauthenticated framed-click negative control',
    )
  }
  const invalid = twinIssue(input, twin, targetLinks)
  if (invalid !== null) return reject('clickjacking_unauth_twin_invalid', invalid)
  if (twin.afterReadback.stateDigest !== twin.beforeReadback.stateDigest) {
    return reject(
      'clickjacking_unauth_twin_changed_state',
      'an unauthenticated framed click also changed the protected state (no victim authority is exercised)',
    )
  }
  // An idempotent public action re-applied to the state it already set also reads "unchanged".
  if (twin.beforeReadback.stateDigest !== before) {
    return reject(
      'clickjacking_unauth_twin_invalid',
      "twin did not start on the victim's pre-state (twin before digest differs from the victim before digest)",
    )
  }
  return {
    oracle: 'browser_clickjacking',
    confirmed: true,
    reasonCode: 'confirmed',
    reason: `cross-site framed trusted click changed protected state (framing basis ${framing.basis})`,
  }
}
