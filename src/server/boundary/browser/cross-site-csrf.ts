/**
 * Mode 2 cross-site request forgery recorder (`layer: boundary`): the host-sealed facts the `browser_csrf` kernel oracle
 * judges, produced by real Chromium on a host-owned virtual origin (never a forged request, never a route).
 *
 * Two arms, each its own browser + isolated context on the SAME canary origin (`kovo-xs-<hex>.invalid`):
 *   - victim: seeded with ONLY the persona's own issued cookies; the canary page submits one HTML form (`POST`) or
 *     navigates top-level (`GET`) to the target URL;
 *   - twin: seeded with nothing (no credential material); the identical form / navigation.
 * Each arm is bracketed by the caller's readback of the victim's protected state (`CrossSiteReadback`, a brokered
 * persona read the verify layer owns), host-stamped on the recorder's clock: `before < request < after`. The twin runs
 * FIRST, wholly before the victim's before-readback: an endpoint that mutates without any session (an idempotent write
 * the victim arm already made would otherwise look unchanged) shows the change on the twin itself and never confirms.
 *
 * The canary page runs on the target's OWN scheme, so Chromium's `Origin` serialization is never nulled by an
 * HTTPS -> HTTP downgrade. Session-cookie custody is attested only from the persona's recorded `Set-Cookie` `SameSite`
 * (`issuedSameSite`); a cookie custody never saw stays out of custody. Cookie values never leave the boundary: every
 * value becomes an HMAC under a per-recording key shared by both arms.
 */
import { createHash, randomBytes } from 'node:crypto'
import type { PersonaCookieRecord } from '../custody/vault-bundle.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import type { Grant } from '../transport/broker.ts'
import {
  crossSiteSeedCookies,
  openCrossSiteBrowserSession,
  personaCrossSiteCookies,
  type CrossSiteLauncher,
} from './cross-site-browser-session.ts'
import { mintCrossSiteVirtualHost } from './cross-site-proxy.ts'
import {
  attachCrossSiteWireRecorder,
  crossSiteCookieHmac,
  crossSiteHostNow,
  type CrossSiteHostSpan,
  type CrossSiteWireExchange,
} from './cross-site-wire-recorder.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import { assertBrowserTierEnabled } from './scoped-browser-visit-validation.ts'

/** One cross-site forgery: an HTML form `POST` (url-encoded fields) or a top-level `GET` navigation. */
export interface CrossSiteCsrfRequest {
  readonly persona: string
  readonly method: 'GET' | 'POST'
  /** Absolute target URL (on a granted origin). */
  readonly url: string
  /** Form fields, in order (`[]` for a `GET`). */
  readonly form: readonly (readonly [string, string])[]
  /** Extra loopback virtual upstreams the run's browser reaches (lab aliases); empty when none. */
  readonly upstreams: VirtualUpstreamMap
  readonly signal: AbortSignal
}

/** What a persona-scoped port asks for: the forgery minus the run's upstreams (the run binds those). */
export type PersonaCrossSiteForgery = Omit<CrossSiteCsrfRequest, 'upstreams'>

/** The caller's lossless readback of the victim's protected state (`lossless: false` = the body was cut). */
export type CrossSiteReadback = () => Promise<{ readonly lossless: boolean; readonly body: string }>

export interface CrossSiteStateReadback {
  readonly lossless: boolean
  /** SHA-256 (hex) of the readback body. */
  readonly stateDigest: string
  readonly hostSpan: CrossSiteHostSpan
}

export interface CrossSiteCsrfArm {
  readonly browserContextId: string
  /** The context was seeded with the persona's issued session cookies (victim) or with nothing (twin). */
  readonly authenticated: boolean
  readonly beforeReadback: CrossSiteStateReadback
  readonly crossSiteRequest: CrossSiteWireExchange
  readonly afterReadback: CrossSiteStateReadback
}

/** A persona cookie whose `SameSite` custody saw on its own `Set-Cookie` (value as the recording's HMAC). */
export interface CrossSiteSessionCookie {
  readonly name: string
  readonly valueHmac: string
  readonly sameSite: 'Strict' | 'Lax' | 'None' | 'omitted'
}

export interface CrossSiteCsrfRecord {
  readonly targetOrigin: string
  readonly canaryOrigin: string
  readonly sessionCookies: readonly CrossSiteSessionCookie[]
  readonly victim: CrossSiteCsrfArm
  readonly twin: CrossSiteCsrfArm
}

export type CrossSiteCsrfOutcome =
  | { readonly kind: 'recorded'; readonly record: CrossSiteCsrfRecord }
  | { readonly kind: 'unavailable'; readonly reason: string }

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

/** The persona cookies whose `SameSite` custody attested off their own `Set-Cookie` (`issuedSameSite`); others stay out. */
function attestedSessionCookies(
  cookies: readonly PersonaCookieRecord[],
  sessionKey: Buffer,
): CrossSiteSessionCookie[] {
  return cookies.flatMap(c =>
    c.issuedSameSite === undefined
      ? []
      : [
          {
            name: c.name,
            valueHmac: crossSiteCookieHmac(sessionKey, c.value),
            sameSite: c.issuedSameSite,
          },
        ],
  )
}

async function stampedReadback(readback: CrossSiteReadback): Promise<CrossSiteStateReadback> {
  const sent = crossSiteHostNow()
  const read = await readback()
  const done = crossSiteHostNow()
  return { lossless: read.lossless, stateDigest: sha256(read.body), hostSpan: { sent, done } }
}

/** Runs inside Chromium on the canary page: the forgery an attacker page would carry. */
function forge(arg: { method: string; url: string; form: [string, string][] }): void {
  if (arg.method === 'GET') {
    location.assign(arg.url)
    return
  }
  const form = document.createElement('form')
  form.method = 'POST'
  form.action = arg.url
  for (const [name, value] of arg.form) {
    const input = document.createElement('input')
    input.type = 'hidden'
    input.name = name
    input.value = value
    form.append(input)
  }
  document.body.append(form)
  form.submit()
}

interface ArmPlan {
  readonly target: URL
  readonly virtualHost: string
  readonly seeds: readonly BrowserSeedCookie[]
  readonly sessionKey: Buffer
  readonly readback: CrossSiteReadback
  readonly launcher: CrossSiteLauncher | undefined
}

/** One arm: fresh browser + context, readback > forged request (recorded off CDP) > readback. */
async function runArm(
  req: CrossSiteCsrfRequest,
  plan: ArmPlan,
): Promise<{ arm: CrossSiteCsrfArm; canaryOrigin: string } | { unavailable: string }> {
  const scheme = plan.target.protocol === 'https:' ? 'https:' : 'http:'
  const session = await openCrossSiteBrowserSession(
    {
      target: plan.target,
      virtualHost: plan.virtualHost,
      seeds: plan.seeds,
      origin: { scheme, extraUpstreams: req.upstreams },
      signal: req.signal,
    },
    plan.launcher,
  )
  if (session.kind === 'unavailable') return { unavailable: session.reason }
  try {
    const recorder = await attachCrossSiteWireRecorder(
      session.page.context(),
      session.page,
      session.browserContextId,
      plan.sessionKey,
    )
    const beforeReadback = await stampedReadback(plan.readback)
    req.signal.throwIfAborted()
    const url = new URL(req.url).href
    await session.page.evaluate(forge, {
      method: req.method,
      url,
      form: req.form.map(([k, v]) => [k, v] as [string, string]),
    })
    const crossSiteRequest = await recorder.settled(url, req.method, req.signal)
    if (crossSiteRequest === null) return { unavailable: 'cross_site_request_not_observed' }
    const afterReadback = await stampedReadback(plan.readback)
    return {
      canaryOrigin: session.canaryOrigin,
      arm: {
        browserContextId: session.browserContextId,
        authenticated: plan.seeds.length > 0,
        beforeReadback,
        crossSiteRequest,
        afterReadback,
      },
    }
  } finally {
    await session.close()
  }
}

/**
 * Record one cross-site forgery as the persona (victim arm) and as a credential-free twin. `unavailable` = no browser
 * runtime, an invalid / out-of-grant URL, nothing seedable, or a request Chromium never put on the wire.
 */
export async function runCrossSiteCsrf(
  req: CrossSiteCsrfRequest,
  grant: Grant,
  readback: CrossSiteReadback,
  launcher?: CrossSiteLauncher,
): Promise<CrossSiteCsrfOutcome> {
  assertBrowserTierEnabled(grant)
  if (!URL.canParse(req.url)) return { kind: 'unavailable', reason: 'cross_site_url_invalid' }
  const target = new URL(new URL(req.url).origin)
  if (target.protocol !== 'http:' && target.protocol !== 'https:')
    return { kind: 'unavailable', reason: 'cross_site_url_invalid' }
  if (!grant.canRead(target.origin)) {
    grant.audit('denied', target.origin)
    return { kind: 'unavailable', reason: 'cross_site_target_out_of_grant' }
  }
  const persona = grant.personas?.get(req.persona)
  const { seeds, dropped } = crossSiteSeedCookies(personaCrossSiteCookies(persona, target), target)
  if (seeds.length === 0) {
    const why = dropped.map(d => `${d.name}(${d.reason})`).join(', ')
    return { kind: 'unavailable', reason: `cross_site_no_seedable_cookies${why ? `: ${why}` : ''}` }
  }
  const sessionKey = randomBytes(32)
  const plan = {
    target,
    virtualHost: mintCrossSiteVirtualHost(),
    sessionKey,
    readback,
    launcher,
  }
  const twin = await runArm(req, { ...plan, seeds: [] })
  if ('unavailable' in twin) return { kind: 'unavailable', reason: twin.unavailable }
  const victim = await runArm(req, { ...plan, seeds })
  if ('unavailable' in victim) return { kind: 'unavailable', reason: victim.unavailable }
  return {
    kind: 'recorded',
    record: {
      targetOrigin: target.origin,
      canaryOrigin: victim.canaryOrigin,
      sessionCookies: attestedSessionCookies(persona?.session?.bundle?.cookies ?? [], sessionKey),
      victim: victim.arm,
      twin: twin.arm,
    },
  }
}
