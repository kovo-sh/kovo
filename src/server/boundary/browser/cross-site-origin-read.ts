/**
 * The Mode 2 cross-origin credentialed read (`layer: boundary`, the CORS witness): one real Chromium read of a target URL
 * from the cross-site page or a sandboxed frame of it. The `page*` functions run inside the page and
 * `pageCrossOriginRead` is also embedded by source text, so none of them may reference this module's scope.
 */
import { randomUUID } from 'node:crypto'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import type { CrossSiteInitiator } from '../../core/ports/browser-witness.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { assertNever } from '../../run-status.ts'
import { isGrantedLabOrigin } from '../auth/lab-secure-cookie.ts'
import type { Grant } from '../transport/broker.ts'
import type { OwnAnswerReason } from '../egress/gateway-headers.ts'
import type { CdpLoadEnd, CdpLoadFailure } from './browser-witness-wire-ledger.ts'
import type { CdpResponder, CrossSiteCdpWitness } from './cross-site-cdp-witness.ts'
import {
  openCrossSiteBrowserSession,
  openCrossSiteChannel,
  type CrossSiteBrowserSession,
  type CrossSiteLauncher,
} from './cross-site-chromium-session.ts'
import { postMessageCarries } from './cross-site-post-message.ts'
import { crossSiteVirtualScheme } from './cross-site-proxy.ts'
import {
  crossSiteSeedCookies,
  nothingSeedable,
  personaCrossSiteCookies,
  type CrossSiteCookieBroker,
  type CrossSiteCookieSource,
} from './cross-site-seed-cookies.ts'

export interface CrossOriginReadRequest {
  readonly persona: string
  /** Host-minted canary origin (`https://kovo-cors-<hex>.invalid`); its host names the virtual origin. */
  readonly canaryOrigin: string
  /** The attacker document that reads: the canary page, or a sandboxed (opaque-origin, `Origin: null`) frame of it. */
  readonly from: CrossSiteInitiator['kind']
  /** Absolute target URL (the credentialed variant's exact URL). */
  readonly targetUrl: string
  /** Only a bodiless no-preflight read is replayed: the probe never re-sends a mutation. */
  readonly method: 'GET' | 'HEAD'
  /** Which copy of the target answers: the live one, or the ONE lab fork the round proves on. */
  readonly universe: LoginUniverse
  /** The session jar the persona's cookies are read through. */
  readonly cookieSource: CrossSiteCookieSource
  readonly signal: AbortSignal
}

/** The read request minus the persona (the persona-scoped port supplies it). */
export type PersonaCorsReadTarget = Omit<CrossOriginReadRequest, 'persona'>

/**
 * Why a read got no whole answer of the target: the host's own proxy answered in its place, the body broke off after the
 * page had the headers, or nothing of the target came (with what Chromium said of the load).
 */
export type CorsReadUnansweredCause =
  | { readonly kind: 'own_proxy'; readonly why: OwnAnswerReason }
  | { readonly kind: 'body_cut'; readonly status: number }
  | {
      readonly kind: 'no_answer'
      readonly chromium:
        | Extract<CdpLoadFailure, { kind: 'load_error' }>
        | Exclude<CdpLoadEnd, { kind: 'failed' }>
    }

/**
 * `read`: the cross-site page script read the body. `blocked`: Chromium refused the page the target's answer.
 * `unanswered`: no whole answer came, which says nothing about the target's policy. `no_cookie`: the persona holds no
 * cookie a browser would send. `unavailable`: no browser, an invalid or out-of-grant request, or an unattested page.
 */
export type CorsCrossOriginReadOutcome =
  | {
      readonly kind: 'read'
      readonly status: number
      /** The CORS-safelisted `Content-Type` the page script read (`''` when absent). */
      readonly contentType: string
      readonly body: string
      readonly seededCookies: number
      /** Cookies Chromium itself attached to the read (CDP ExtraInfo); `null` = not observed. */
      readonly attachedCookies: number | null
      /** The document that read the body, as Chromium and the CDP witness named it. */
      readonly initiator: CrossSiteInitiator
    }
  | {
      readonly kind: 'blocked'
      readonly detail: string
      readonly seededCookies: number
      readonly attachedCookies: number | null
    }
  | {
      readonly kind: 'unanswered'
      readonly cause: CorsReadUnansweredCause
      readonly seededCookies: number
      readonly attachedCookies: number | null
    }
  | { readonly kind: 'no_cookie'; readonly reason: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** What failed in the page: the `fetch` itself, or only the body read after it had the headers. */
type PageReadFailure =
  | { readonly at: 'fetch'; readonly detail: string }
  | { readonly at: 'body'; readonly status: number }

type PageReadResult =
  | {
      readonly ok: true
      /** The origin Chromium ran the read from (`self.origin`), i.e. the `Origin` it sent. */
      readonly origin: string
      readonly status: number
      readonly contentType: string
      readonly body: string
    }
  | { readonly ok: false; readonly origin: string; readonly failure: PageReadFailure }

/** Runs inside Chromium on the cross-site page: a real credentialed CORS read (never follows a redirect). */
async function pageCrossOriginRead(arg: { url: string; method: string }): Promise<PageReadResult> {
  const origin = self.origin
  let r: Response
  try {
    r = await fetch(arg.url, {
      method: arg.method,
      credentials: 'include',
      mode: 'cors',
      redirect: 'error',
      cache: 'no-store',
    })
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
    return { ok: false, origin, failure: { at: 'fetch', detail } }
  }
  if (r.type === 'opaque' || r.type === 'opaqueredirect')
    return { ok: false, origin, failure: { at: 'fetch', detail: `opaque_${r.type}` } }
  const contentType = r.headers.get('content-type') ?? ''
  try {
    return { ok: true, origin, status: r.status, contentType, body: await r.text() }
  } catch {
    return { ok: false, origin, failure: { at: 'body', status: r.status } }
  }
}

/** The page-side handle of the sandboxed reader frame, installed by {@link pageOpenOpaqueReader}. */
const OPAQUE_READER = '__kovoOpaqueReader'

/**
 * The sandboxed reader's whole document (host-authored): it announces itself, runs each job its embedder posts through the
 * same credentialed read as the canary page, and posts the result back.
 */
const OPAQUE_READER_DOCUMENT = `<!doctype html><script>
const read = ${pageCrossOriginRead.toString()};
addEventListener('message', async e => {
  if (e.source !== parent) return;
  parent.postMessage({ job: e.data.job, result: await read(e.data.arg) }, '*');
});
parent.postMessage({ job: 'ready' }, '*');
</script>`

/** Runs inside Chromium on the canary page: embed the sandboxed reader and wait until its script runs. */
async function pageOpenOpaqueReader(arg: { handle: string; html: string }): Promise<void> {
  const frame = document.createElement('iframe')
  frame.setAttribute('sandbox', 'allow-scripts')
  frame.setAttribute('allow', 'local-network-access')
  frame.srcdoc = arg.html
  Reflect.set(globalThis, arg.handle, frame)
  await new Promise<void>(resolve => {
    addEventListener('message', function ready(e) {
      if (e.source !== frame.contentWindow || e.data?.job !== 'ready') return
      removeEventListener('message', ready)
      resolve()
    })
    document.body.append(frame)
  })
}

/** Runs inside Chromium on the canary page: hand the reader one job; only that frame's own answer is taken. */
async function pageRunOpaqueReader(arg: {
  handle: string
  job: string
  read: { url: string; method: string }
}): Promise<PageReadResult> {
  const frame: unknown = Reflect.get(globalThis, arg.handle)
  if (!(frame instanceof HTMLIFrameElement) || frame.contentWindow === null)
    throw new Error('cross_site_opaque_reader_missing')
  const reader = frame.contentWindow
  return await new Promise<PageReadResult>(resolve => {
    addEventListener('message', function answer(e) {
      if (e.source !== reader || e.origin !== 'null' || e.data?.job !== arg.job) return
      removeEventListener('message', answer)
      resolve(e.data.result)
    })
    reader.postMessage({ job: arg.job, arg: arg.read }, '*')
  })
}

/** One read by the requested document, and the host's attestation of who that document was. */
type AttestedRead =
  | {
      readonly kind: 'done'
      readonly result: PageReadResult
      readonly initiator: CrossSiteInitiator
    }
  | { readonly kind: 'unattested'; readonly reason: string }

/** Wait for the page's witness to settle: `null` once it has, else why its record is incomplete. An abort rejects. */
async function witnessGapOf(
  session: CrossSiteBrowserSession,
  signal: AbortSignal,
): Promise<string | null> {
  const drained = await session.witness.drain(signal)
  signal.throwIfAborted()
  switch (drained.kind) {
    case 'settled':
      return null
    case 'deadline':
      return `cors_probe_drain_deadline: ${drained.pending.join(', ')}`
    default:
      return assertNever(drained, 'WitnessDrain')
  }
}

async function readFrom(
  session: CrossSiteBrowserSession,
  from: CrossSiteInitiator['kind'],
  read: { url: string; method: string },
  signal: AbortSignal,
): Promise<AttestedRead> {
  const canary = requireCanonicalOrigin(session.canaryOrigin)
  switch (from) {
    case 'canary': {
      const result = await session.page.evaluate(pageCrossOriginRead, read)
      return { kind: 'done', result, initiator: { kind: 'canary', origin: canary } }
    }
    case 'opaque_child': {
      const opened = { handle: OPAQUE_READER, html: OPAQUE_READER_DOCUMENT }
      await session.page.evaluate(pageOpenOpaqueReader, opened)
      // Chromium starts a sandboxed `srcdoc` on its own: only once it is instrumented are its message and request seen.
      const unready = await witnessGapOf(session, signal)
      if (unready !== null) return { kind: 'unattested', reason: unready }
      const job = randomUUID()
      const result = await session.page.evaluate(pageRunOpaqueReader, {
        ...{ handle: OPAQUE_READER, job, read },
      })
      const unsettled = await witnessGapOf(session, signal)
      if (unsettled !== null) return { kind: 'unattested', reason: unsettled }
      // The frame the isolated-world listener saw receive this very job, from the canary page.
      const log = session.witness.messageLog()
      const receivers = log.messages
        .filter(m => m.isTrusted && m.origin === canary && postMessageCarries(m.data, job))
        .map(m => m.receiver)
      const [receiver, ...others] = receivers
      // Only a complete log proves this frame the sole receiver.
      if (
        log.kind !== 'complete' ||
        receiver === undefined ||
        others.length > 0 ||
        receiver.selfOrigin !== 'null'
      )
        return { kind: 'unattested', reason: 'cors_probe_opaque_frame_unattested' }
      const { frameId } = receiver
      const initiator = { kind: 'opaque_child' as const, embedderOrigin: canary, frameId }
      return { kind: 'done', result, initiator }
    }
    default:
      return assertNever(from, 'CrossSiteInitiator')
  }
}

/** Distinct cookie names Chromium attached to requests for `url` (`null` when no ExtraInfo was observed). */
function attachedCookiesFor(witness: CrossSiteCdpWitness, url: string): number | null {
  const seen = witness.requests().filter(r => r.url === url && r.extraInfoSeen)
  return seen.length === 0 ? null : new Set(seen.flatMap(r => r.attachedCookieNames)).size
}

/** Whether Chromium refused the page the target's answer, or no whole answer of the target came. */
export function failedReadOf(
  page: PageReadFailure,
  responder: CdpResponder,
):
  | { readonly kind: 'blocked'; readonly detail: string }
  | { readonly kind: 'unanswered'; readonly cause: CorsReadUnansweredCause } {
  // The proxy's own answer allows no origin, so Chromium refuses it too: that refusal is not about the target.
  if (responder.kind === 'own_proxy')
    return { kind: 'unanswered', cause: { kind: 'own_proxy', why: responder.why } }
  if (page.at === 'body')
    return { kind: 'unanswered', cause: { kind: 'body_cut', status: page.status } }
  const blocked = { kind: 'blocked', detail: page.detail } as const
  if (responder.kind === 'target') return blocked
  const { chromium } = responder
  if (chromium.kind !== 'failed')
    return { kind: 'unanswered', cause: { kind: 'no_answer', chromium } }
  const { failure } = chromium
  switch (failure.kind) {
    // Named by Chromium: the record of the answer it refused may still be on its way.
    case 'cors_refused':
    case 'browser_blocked':
      return blocked
    case 'load_error':
      return { kind: 'unanswered', cause: { kind: 'no_answer', chromium: failure } }
    default:
      return assertNever(failure, 'CdpLoadFailure')
  }
}

function readOrigins(req: CrossOriginReadRequest): { target: URL; canary: URL } | string {
  if (!URL.canParse(req.targetUrl) || !URL.canParse(req.canaryOrigin))
    return 'cors_probe_url_invalid'
  const target = new URL(req.targetUrl)
  const canary = new URL(req.canaryOrigin)
  const http = (u: URL) => u.protocol === 'http:' || u.protocol === 'https:'
  if (!http(target) || !http(canary) || canary.origin !== req.canaryOrigin)
    return 'cors_probe_url_invalid'
  if (canary.hostname === target.hostname) return 'cors_probe_canary_same_origin'
  // The page runs on `crossSiteVirtualScheme(target)`: a canary of another scheme is an origin Chromium never uses.
  if (canary.protocol !== crossSiteVirtualScheme(target)) return 'cors_probe_canary_scheme_mismatch'
  if (req.method !== 'GET' && req.method !== 'HEAD') return 'cors_probe_method_not_read'
  return { target, canary }
}

/**
 * One real Chromium credentialed cross-origin read of `targetUrl` from the cross-site page, seeded with ONLY `persona`'s
 * own cookies, as its session jar left them.
 */
export async function runCrossSiteRead(
  req: CrossOriginReadRequest,
  grant: Grant,
  broker: CrossSiteCookieBroker,
  launcher?: CrossSiteLauncher,
): Promise<CorsCrossOriginReadOutcome> {
  const origins = readOrigins(req)
  if (typeof origins === 'string') return { kind: 'unavailable', reason: origins }
  const { target, canary } = origins
  if (!grant.canRead(target.origin)) {
    grant.audit('denied', target.origin)
    return { kind: 'unavailable', reason: 'cors_probe_target_out_of_grant' }
  }
  const cookies = personaCrossSiteCookies(
    broker,
    { persona: req.persona, source: req.cookieSource, universe: req.universe },
    target,
    grant,
  )
  if (cookies.length === 0)
    return { kind: 'no_cookie', reason: 'cors_probe_persona_no_browser_cookies' }
  const { seeds, dropped } = crossSiteSeedCookies(cookies, target)
  if (seeds.length === 0)
    return {
      kind: 'no_cookie',
      reason: nothingSeedable('cross_site_no_seedable_cookies', dropped),
    }
  const session = await openCrossSiteBrowserSession(
    {
      target,
      virtualHost: canary.hostname,
      seeds,
      origin: {
        scheme: crossSiteVirtualScheme(target),
        universe: req.universe,
        extraUpstreams: new Map(),
        wsCookies: { kind: 'unobserved' },
        custody: { kind: 'read_only' },
        isLabOrigin: isGrantedLabOrigin({ allowLocalLab: grantAllowsLocalLab(grant), grant }),
      },
      signal: req.signal,
    },
    launcher,
  )
  if (session.kind === 'unavailable') return session
  const channel = openCrossSiteChannel(grant, req.persona)
  try {
    req.signal.throwIfAborted()
    const job = { url: target.href, method: req.method }
    const read = await readFrom(session, req.from, job, req.signal)
    if (read.kind === 'unattested') return { kind: 'unavailable', reason: read.reason }
    const { result: r, initiator } = read
    // Fail closed unless the reader's own origin (the `Origin` Chromium sent) is the one it was asked to read from: the
    // requested canary, or the opaque origin of its sandboxed frame.
    const expected = initiator.kind === 'canary' ? canary.origin : 'null'
    if (session.canaryOrigin !== canary.origin || r.origin !== expected)
      return {
        kind: 'unavailable',
        reason: `cors_probe_canary_origin_mismatch: page ran on ${r.origin}, not ${expected}`,
      }
    // The read's CDP events may trail its settled promise: the cookies are read once its request settled.
    const gap = await witnessGapOf(session, req.signal)
    if (gap !== null) return { kind: 'unavailable', reason: gap }
    const attachedCookies = attachedCookiesFor(session.witness, target.href)
    if (!r.ok) {
      // The page sends other requests too: only this read's own says who answered it.
      const sent = session.witness
        .requests()
        .findLast(q => q.url === target.href && q.method === req.method)
      if (sent === undefined) return { kind: 'unavailable', reason: 'cors_probe_read_unwitnessed' }
      const failed = failedReadOf(r.failure, sent.responder)
      return { ...failed, seededCookies: seeds.length, attachedCookies }
    }
    return {
      kind: 'read',
      status: r.status,
      contentType: r.contentType,
      body: r.body,
      seededCookies: seeds.length,
      attachedCookies,
      initiator,
    }
  } finally {
    await session.close()
    channel.close(true)
  }
}
