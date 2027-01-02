/**
 * Cross-site frame-embedding (clickjacking) kernel input assembly (`layer: verify`): projects one `kovo.diff`
 * cross-site recording — the owner page's CDP witness (host-dispatched click, two-stage OOPIF hit test, isolated-world
 * activation, dialog and frame-survival facts), its sealed wire exchanges, the host-stamped `observe()` readbacks, and
 * the unauthenticated `control` page as `unauthFramedTwin` — onto `BrowserClickjackingInput` and judges it through the
 * kernel oracle `evaluateBrowserClickjacking`. A target that refuses the framed document to a signed-out visitor leaves the
 * `control` page nothing to click: that arm is its sealed refusal instead of a click. Each clicking arm carries its
 * host-recorded `actionSite` (CDP embedder document URL and dispatched point of its click plus the page's canonical action transcript), so the kernel binds the twin to
 * the owner's exact framed click instead of trusting whatever the `control` page clicked. Every missing fact becomes
 * an unsealed / NaN-spanned value the kernel rejects (never synthesized evidence).
 */
import { createHash } from 'node:crypto'
import {
  type BrowserClickjackingInput,
  type OopifHitTest,
  type ProtectedStateReadback,
  type SealedActionSite,
  type SealedClickAction,
  type SealedFramedDocument,
  type UnauthFramedTwin,
} from '../../kernel/oracles/browser-clickjacking.ts'
import type { CrossSiteOriginPageSession } from '../../boundary/browser/cross-site-browser-session.ts'
import type {
  ControlRendering,
  CrossSiteDispatchedClick,
} from '../../boundary/browser/cross-site-cdp-witness.ts'
import type { KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import { evaluateBrowserClickjacking } from '../../kernel/index.ts'
import type { BrowserClickjackingRejectCode } from '../../kernel/oracles/browser-clickjacking.ts'
import {
  redirectAwayTarget,
  redirectHop,
  type RedirectAnswer,
} from '../../kernel/support/redirect-away-target.ts'
import { compareSchemefulSite } from '../../kernel/support/schemeful-site.ts'
import { normRedirectPath } from '../../core/http/canonical-path-redirect.ts'
import type { CrossSiteKernelJudge } from './prove-cross-site-round-records.ts'
import { assertNever } from '../../run-status.ts'
import type { CrossSiteWireExchange } from '../../core/ports/browser-witness.ts'
import { completeExchangesOf, unseenSinceOf, witnessedExchangesOf } from './cross-site-wire-log.ts'

/** One framed-click arm: its page session, its action transcript, and the `observe()` readbacks bracketing it. */
export interface CrossSiteClickjackingArm {
  readonly session: CrossSiteOriginPageSession
  readonly actions: () => readonly string[]
  readonly beforeReadback: ProtectedStateReadback
  readonly afterReadback: ProtectedStateReadback
}

export interface CrossSiteClickjackingRecord {
  readonly targetOrigin: string
  readonly embedderOrigin: string
  readonly victim: CrossSiteClickjackingArm
  /** The readback taken after the pre-click drain, immediately before the owner click (`null`: none was taken). */
  readonly preClickStabilityReadback: ProtectedStateReadback | null
  /** The unauthenticated `control` arm (`null`: none, the kernel rejects `clickjacking_missing_unauth_twin`). */
  readonly twin: CrossSiteClickjackingArm | null
}

/** A framed load that only the signed-out browser was redirected on, to an address the kernel does not read as a refusal. */
export interface OpenFramedRedirect {
  /** The load the owner clicked into. */
  readonly framed: SealedFramedDocument
  /** The same load by the `control` arm. */
  readonly redirected: SealedFramedDocument
  readonly location: URL
}

/** The host's relayed clickjacking kernel judgement (never synthesized outside the kernel). */
export type CrossSiteClickjackingJudgement = KernelWitnessRelay & {
  readonly oracle: 'browser_clickjacking'
  readonly reasonCode: string
  readonly reason: string
  /** URL of the framed target document the owner clicked into (`null`: none sealed). */
  readonly framedUrl: string | null
  /** The request that loaded that document: what a finding names (`null`: none sealed). */
  readonly framedRequest: CrossSiteWireExchange | null
  /** The owner click's embedder document, point and action-transcript digest the twin was bound to (`null`: none). */
  readonly actionSite: {
    readonly embedderUrl: string
    readonly point: { readonly x: number; readonly y: number }
    readonly actionTranscriptSha256: string
  } | null
  /** The one open question of a rejection whose every other gate held (`null`: confirmed, or rejected on more). */
  readonly openRedirect: OpenFramedRedirect | null
}

const UNSPANNED = { sent: Number.NaN, done: Number.NaN }

const UNSEALED_DOC: SealedFramedDocument = {
  sealed: false,
  browserContextId: '',
  frameId: '',
  url: '',
  status: 0,
  requestHeaders: { kind: 'truncated' },
  responseHeaders: { kind: 'truncated' },
  hostSpan: UNSPANNED,
}

const UNSEALED_CLICK_ACTION: SealedClickAction = {
  sealed: false,
  browserContextId: '',
  hasUserGesture: false,
  frameId: '',
  hostSpan: UNSPANNED,
}

const UNSEALED_ACTION_SITE: SealedActionSite = {
  sealed: false,
  embedderUrl: '',
  point: { x: Number.NaN, y: Number.NaN },
  actionTranscript: [],
}

const MISSING_READBACK: ProtectedStateReadback = {
  lossless: false,
  stateDigest: '',
  hostSpan: UNSPANNED,
}

const hitFrameOf = (click: CrossSiteDispatchedClick | undefined): string | null =>
  click?.hitTest.kind === 'hit' ? click.hitTest.top.contentFrameId : null

/** A framed document and the request that loaded it. */
interface FramedDocument {
  readonly document: SealedFramedDocument
  readonly request: CrossSiteWireExchange
}

/**
 * The ONE target-origin document load into `frameId` that completed before `click` was sent (redirect hops excluded).
 * Zero or several such loads return `null` (fail closed: the displayed document is never guessed), and so does a log
 * that may miss a request sent before the click: the load it shows need not be the only one. A load Chromium failed
 * (framing or embedder policy refusal, cut body) was answered but never displayed whole: it is unsealed here.
 */
function framedDocumentBefore(
  session: CrossSiteOriginPageSession,
  targetOrigin: string,
  frameId: string,
  click: CrossSiteDispatchedClick,
): FramedDocument | null {
  const log = session.wireLog()
  if (!(unseenSinceOf(log) > click.hostSpan.sent)) return null
  const loads = witnessedExchangesOf(log).filter(({ exchange: ex }) => {
    // The frame's own subresources and fetches carry its id too: only a document load displays anything.
    if (ex.resourceType !== 'document') return false
    if (ex.frameId !== frameId || URL.parse(ex.url)?.origin !== targetOrigin) return false
    if (ex.status >= 300 && ex.status < 400) return false
    return ex.hostSpan.done < click.hostSpan.sent
  })
  if (loads.length !== 1) return null
  const ex = loads[0]!.exchange
  const document = {
    sealed: ex.sealed && !ex.loadFailed,
    browserContextId: ex.browserContextId,
    frameId,
    url: ex.url,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    responseHeaders: ex.responseHeaders,
    hostSpan: ex.hostSpan,
  }
  return { document, request: ex }
}

/**
 * The arm's first click, its hit frame, that frame's pre-click framed document, and the context's input count. The
 * witness only records the clicks it dispatched on the root page; a popup's Playwright click or any other input verb
 * (fill, press, check, hover, ...) anywhere in the context reaches Chromium too, so the count handed to the kernel is
 * every host-counted input of the context (`dispatchedInputs`), never fewer than the witnessed clicks (fail closed).
 */
function armFacts(session: CrossSiteOriginPageSession, targetOrigin: string) {
  const clicks = session.witness.dispatchedClicks()
  const click = clicks[0]
  const frameId = hitFrameOf(click)
  const framed =
    click !== undefined && frameId !== null
      ? framedDocumentBefore(session, targetOrigin, frameId, click)
      : null
  const inputsInContext = Math.max(clicks.length, session.dispatchedInputs())
  const framedDoc = framed?.document ?? null
  return { click, frameId, framedDoc, framedRequest: framed?.request ?? null, inputsInContext }
}

/** The click's sealed activation, in the browser context whose own CDP witness recorded it. */
const clickActionOf = (
  session: CrossSiteOriginPageSession,
  click: CrossSiteDispatchedClick | undefined,
): SealedClickAction => {
  const action = click?.clickAction() ?? null
  return action === null
    ? UNSEALED_CLICK_ACTION
    : { ...action, browserContextId: session.browserContextId }
}

/** The arm's click site: the dispatched click's CDP embedder URL and point plus the page's action transcript. */
function actionSiteOf(
  click: CrossSiteDispatchedClick | undefined,
  actions: readonly string[],
): SealedActionSite {
  if (click === undefined || click.embedderUrl === null) return UNSEALED_ACTION_SITE
  return {
    sealed: true,
    embedderUrl: click.embedderUrl,
    point: click.point,
    actionTranscript: actions,
  }
}

/**
 * The twin's ONE answer to the framed document the owner clicked into, when the target refused it (a redirect, `401` or
 * `403`; the kernel judges which). Any other load of that URL in the context, served or not, returns `null`: the refusal
 * is then not the whole story.
 */
function refusedDocumentOf(
  session: CrossSiteOriginPageSession,
  framedUrl: string,
): SealedFramedDocument | null {
  const exchanges = completeExchangesOf(session.wireLog())
  if (exchanges === null) return null
  const loads = exchanges
    .map(e => e.exchange)
    .filter(ex => ex.resourceType === 'document' && ex.url === framedUrl)
  const [only, ...rest] = loads
  if (only === undefined || rest.length > 0 || only.frameId === null) return null
  if (only.status < 300 || only.status >= 500) return null
  return {
    sealed: only.sealed,
    browserContextId: only.browserContextId,
    frameId: only.frameId,
    url: only.url,
    status: only.status,
    requestHeaders: only.requestHeaders,
    responseHeaders: only.responseHeaders,
    hostSpan: only.hostSpan,
  }
}

/** The control arm: refused the framed document with no input dispatched, else its framed click. */
function unauthFramedTwinOf(
  arm: CrossSiteClickjackingArm,
  targetOrigin: string,
  framedUrl: string | null,
): UnauthFramedTwin {
  const { click, framedDoc, inputsInContext } = armFacts(arm.session, targetOrigin)
  const context = {
    browserContextId: arm.session.browserContextId,
    authenticated: arm.session.authenticated,
    dispatchedClicksInContext: inputsInContext,
    beforeReadback: arm.beforeReadback,
    afterReadback: arm.afterReadback,
  }
  const refused =
    inputsInContext === 0 && framedUrl !== null ? refusedDocumentOf(arm.session, framedUrl) : null
  if (refused !== null) return { kind: 'document_refused', ...context, framedDocumentCdp: refused }
  return {
    kind: 'clicked',
    ...context,
    actionSite: actionSiteOf(click, arm.actions()),
    framedDocumentCdp: framedDoc ?? UNSEALED_DOC,
    clickActionCdp: clickActionOf(arm.session, click),
  }
}

/** The kernel's opacity number: a rendering the host could not read is `NaN`, which the kernel rejects. */
function opacityOf(rendering: ControlRendering): number {
  switch (rendering.kind) {
    case 'computed':
      return rendering.opacity
    case 'unreadable':
      return Number.NaN
    default:
      return assertNever(rendering, 'ControlRendering')
  }
}

/** Folded last path segment (`''`: the root path). */
const lastSegmentOf = (url: URL): string => normRedirectPath(url.pathname).split('/').at(-1) ?? ''

/**
 * Where a signed-out `3xx` sent its caller, when nothing recorded says what that address is: one readable same-site hop
 * that the kernel does not read as a sign-in redirect. A hop from or to the root path, or one that keeps the last path
 * segment (a locale, mount or trailing-slash move), may re-serve the very page that was asked for: `null`, like any other
 * answer.
 */
export function unknownRedirectTargetOf(answer: RedirectAnswer, siteOrigin: string): URL | null {
  const hop = redirectHop(answer)
  const request = URL.parse(answer.url)
  if (hop === null || request === null || redirectAwayTarget(hop, answer, siteOrigin)) return null
  const { target } = hop
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return null
  const site = compareSchemefulSite(target.origin, siteOrigin).kind
  if (site !== 'same-origin' && site !== 'same-site') return null
  const [asked, landed] = [lastSegmentOf(request), lastSegmentOf(target)]
  return asked === '' || landed === '' || asked === landed ? null : target
}

/**
 * The open redirect behind a rejected control arm. The kernel is asked once more, in memory alone, with that one status as
 * a `403`: only a round it would then confirm leaves nothing but the redirect open. The answer is never a verdict.
 */
function openRedirectOf(
  input: BrowserClickjackingInput,
  reasonCode: string,
): OpenFramedRedirect | null {
  const { unauthFramedTwin: twin, framedDocumentCdp: framed, targetOrigin } = input
  const isTwinRejected =
    reasonCode === ('clickjacking_unauth_twin_invalid' satisfies BrowserClickjackingRejectCode)
  if (!isTwinRejected || twin?.kind !== 'document_refused') return null
  const redirected = twin.framedDocumentCdp
  const location = unknownRedirectTargetOf(redirected, targetOrigin)
  if (location === null) return null
  const unauthFramedTwin = { ...twin, framedDocumentCdp: { ...redirected, status: 403 } }
  const isOnlyGap = evaluateBrowserClickjacking({ ...input, unauthFramedTwin }).confirmed
  return isOnlyGap ? { framed, redirected, location } : null
}

/** Assemble the host-sealed `BrowserClickjackingInput` and judge it through `evaluateBrowserClickjacking`. */
export function judgeCrossSiteClickjacking(
  record: CrossSiteClickjackingRecord,
  judge: CrossSiteKernelJudge,
): CrossSiteClickjackingJudgement {
  const { session } = record.victim
  const { click, frameId, framedDoc, framedRequest, inputsInContext } = armFacts(
    session,
    record.targetOrigin,
  )
  const actionSite = actionSiteOf(click, record.victim.actions())
  const hit = click?.hitTest
  const hitTest: OopifHitTest =
    hit?.kind === 'hit'
      ? {
          top: hit.top,
          child: hit.child,
          controlComputed: { opacity: opacityOf(hit.controlRendering) },
        }
      : {
          top: { hitNodeId: 0, iframeOwnerNodeId: -1, contentFrameId: '' },
          child: { frameId: '', hitNodeId: 0, controlNodeId: -1 },
          controlComputed: { opacity: 0 },
        }
  const input: BrowserClickjackingInput = {
    targetOrigin: record.targetOrigin,
    embedderOrigin: record.embedderOrigin,
    browserContextId: session.browserContextId,
    targetAuthenticated: session.authenticated,
    childFrameId: frameId ?? '',
    beforeReadback: record.victim.beforeReadback,
    framedDocumentCdp: framedDoc ?? UNSEALED_DOC,
    preClickStabilityReadback: record.preClickStabilityReadback ?? MISSING_READBACK,
    hitTest,
    click: { dispatchedClicksInContext: inputsInContext, hostSpan: click?.hostSpan ?? UNSPANNED },
    clickActionCdp: clickActionOf(session, click),
    actionSite,
    afterReadback: record.victim.afterReadback,
    dialogEventsCount: session.witness.dialogEventsCount(),
    frameSurvival:
      click !== undefined && frameId !== null
        ? session.witness.frameSurvival(frameId, click)
        : {
            preClickAttachedFrameId: null,
            postClickAttachedFrameId: null,
            embedderTopLevelNavigations: 0,
          },
    unauthFramedTwin:
      record.twin === null
        ? null
        : unauthFramedTwinOf(record.twin, record.targetOrigin, framedDoc?.url ?? null),
  }
  const v = judge(() => evaluateBrowserClickjacking(input))
  // The kernel words every unrendered control as opacity 0: say when the host never read one.
  const unread =
    hit?.kind === 'hit' && hit.controlRendering.kind === 'unreadable'
      ? ` (the host could not read the control's rendering: ${hit.controlRendering.why})`
      : ''
  return {
    oracle: v.oracle,
    ...(v.confirmed ? { confirmed: v.confirmed, witness: v } : { confirmed: v.confirmed }),
    reasonCode: v.reasonCode,
    reason: `${v.reason}${unread}`,
    framedUrl: framedDoc?.url ?? null,
    framedRequest,
    actionSite: actionSite.sealed
      ? {
          embedderUrl: actionSite.embedderUrl,
          point: actionSite.point,
          actionTranscriptSha256: createHash('sha256')
            .update(JSON.stringify(actionSite.actionTranscript))
            .digest('hex'),
        }
      : null,
    openRedirect: v.confirmed ? null : openRedirectOf(input, v.reasonCode),
  }
}
