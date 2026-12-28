/**
 * The requests of a sign-in browser that Kovo itself refused: its egress proxy, the judge of the page's writes
 * (`form-login-write-guard.ts`) and the limit on the origins an account signs in at. A sign-in page whose script Kovo refused
 * renders no form, which looks exactly like a wrong sign-in URL: naming the refused request tells the two apart.
 * Secret-free: `origin + pathname` only, and every vault secret is redacted out of the proxy's reason.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { EgressDenyCode } from '../egress/gateway.ts'
import type { SignInErrorResponse } from './login-observation.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { UnansweredNavigation } from './sign-in-lab-reachability.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'

export interface SignInBlockedRequest {
  /**
   * Chromium's resource type of the request (`script`, `fetch`, …); null when the page never announced a request the
   * refusal covers (a speculative preconnect, say): then nothing attests the page needed it.
   */
  readonly resourceType: string | null
  /** `origin + pathname` of the refused request; null when it was not an http(s) URL. */
  readonly url: string | null
  readonly code: EgressDenyCode
  readonly reason: string
  /**
   * Losing it can stop the sign-in (a script or an API call), not only change how the page looks. Of what an origin limit
   * refused, only the request that handed over the secret: a page calls many outside hosts it signs in well without. Of
   * the lab's own address asked for over https, every script and API call.
   * On a page that then showed no control at all, every such request is needed (`observeSignInPage`).
   */
  readonly needed: boolean
  readonly refusedBy: SignInRefuser
}

/**
 * `origin_limit`: the request went to no origin this account may use, which its owner can change. `write_gate`: the judge of
 * the page's writes refused it, by a rule that a newer Kovo need not change. `redirect_address`: a redirect led to an address
 * this sign-in may not go to, as its `reason` says. `kovo`: anything else of Kovo's own.
 */
export type SignInRefuser = 'kovo' | 'write_gate' | 'redirect_address' | 'origin_limit'

/** A request the sign-in browser's own router stopped before it reached the proxy. */
export interface RefusedHop {
  readonly url: URL
  readonly resourceType: string
  readonly reason: string
  readonly refusedBy: Extract<SignInRefuser, 'kovo' | 'origin_limit'>
  /** It carried the password or the code Kovo had just typed. */
  readonly carriesSecret: boolean
  /** It was the sign-in page's own navigation, and its host resolved to no address at all. */
  readonly unresolvedNavigation: boolean
  /** It asked for the lab's own http address over https (`httpsAskedOfLab`): the page gets nothing of the app there. */
  readonly overHttps: boolean
}

interface ProxyDenial {
  readonly url: string
  readonly origin: string
  readonly code: EgressDenyCode
  readonly reason: string
}

/** A request the judge of the page's writes refused, or a redirect that would have repeated one. */
export interface RefusedWrite extends ProxyDenial {
  /** It may have been the sign-in itself; anything else the page sent in the background took nothing away. */
  readonly lostSignIn: boolean
}

/** What the CDP gate refused, by the rule that refused it: each kind holds only what its own rule can tell. */
export type SignInGateRefusal =
  | (RefusedWrite & { readonly kind: 'write' })
  /** Where a redirect led is no address this sign-in may go to, whatever its method. */
  | { readonly kind: 'redirect_address'; readonly url: URL; readonly reason: string }
  /** Nothing a sign-in page needs to send, or a request Kovo failed to judge. */
  | { readonly kind: 'kovo'; readonly url: URL; readonly reason: string }

/** A refusal as it is kept, with the rule its kind names. */
interface KeptRefusal extends RefusedWrite {
  readonly refusedBy: Exclude<SignInRefuser, 'origin_limit'>
}

/** A refusal without a kind is a write's: the request router tells no other one here. */
function keptRefusal(refusal: SignInGateRefusal | RefusedWrite): KeptRefusal {
  if (!('kind' in refusal)) return { ...refusal, refusedBy: 'write_gate' }
  switch (refusal.kind) {
    case 'write': {
      const { kind: _, ...write } = refusal
      return { ...write, refusedBy: 'write_gate' }
    }
    case 'redirect_address':
    case 'kovo': {
      const { kind, url, reason } = refusal
      return {
        ...{ url: url.href, origin: url.origin, code: 'scope_denied', reason },
        ...{ lostSignIn: kind === 'redirect_address', refusedBy: kind },
      }
    }
    default:
      return assertNever(refusal)
  }
}

/** One sign-in's refused requests: the proxy reports each denial, the page tells what kind of resource it was. */
export interface SignInBlockRecorder {
  attach(page: Pick<AuthBrowserPage, 'on'>): void
  onDenied(denial: ProxyDenial): void
  onRefusedWrite(refusal: SignInGateRefusal | RefusedWrite): void
  onRefusedHop(hop: RefusedHop): void
  /**
   * Returns a call for a control the sign-in did not go through: what was refused since cost it nothing. What the CDP gate
   * refused stays listed, as background requests; the rest is forgotten.
   */
  checkpoint(): () => void
  blockedRequests(secrets: readonly string[]): SignInBlockedRequest[]
  /** The sign-in page's own navigation the router stopped because its host resolved to no address, or null. */
  unresolvedNavigation(): UnansweredNavigation | null
}

/**
 * What one proxy refusal covers. A plain-HTTP refusal names the request's own URL. An HTTPS refusal happens at
 * CONNECT, before any path is sent: the proxy reports the bare origin (`url === origin`), and the refused tunnel
 * carried every request the page made to that origin.
 */
type RefusalScope = { kind: 'request'; url: string } | { kind: 'tunnel'; origin: string }

function refusalScope({ url, origin }: ProxyDenial): RefusalScope {
  return url === origin
    ? { kind: 'tunnel', origin: normalizedOrigin(origin) ?? origin }
    : { kind: 'request', url }
}

function normalizedOrigin(url: string): string | null {
  return URL.canParse(url) ? new URL(url).origin : null
}

interface AnnouncedRequest {
  readonly url: string
  readonly resourceType: string
}

/** The page's own requests a refusal covers, needed ones first; empty when the page announced none of them. */
function coveredRequests(
  scope: RefusalScope,
  announced: ReadonlyMap<string, string>,
): AnnouncedRequest[] {
  const covered: AnnouncedRequest[] = []
  switch (scope.kind) {
    case 'request': {
      const resourceType = announced.get(scope.url)
      if (resourceType !== undefined) covered.push({ url: scope.url, resourceType })
      break
    }
    case 'tunnel':
      for (const [url, resourceType] of announced) {
        if (normalizedOrigin(url) === scope.origin) covered.push({ url, resourceType })
      }
      break
    default:
      assertNever(scope)
  }
  return covered.sort(
    (a, b) => Number(canStopSignIn(b.resourceType)) - Number(canStopSignIn(a.resourceType)),
  )
}

export function createSignInBlockRecorder(): SignInBlockRecorder {
  const resourceTypes = new Map<string, string>()
  const denials = new Map<string, ProxyDenial>()
  /** By rule, code, origin and path: a refused poll is sent again and again, each time with another query. */
  const kept = new Map<string, KeptRefusal>()
  /** By `origin + pathname`: a page asks an outside host again and again. */
  const hops = new Map<string, RefusedHop>()
  return {
    attach(page) {
      page.on?.('request', (raw: unknown) => {
        const req = raw as { url?: () => string; resourceType?: () => string } | null
        const url = req?.url?.()
        const type = req?.resourceType?.()
        if (url !== undefined && type !== undefined) resourceTypes.set(url, type)
      })
    },
    // The proxy's credential challenge is the start of every connection (Chromium answers it and sends the request
    // again), never a refusal. A page that retries a refused request is one refusal.
    onDenied({ url, origin, code, reason }) {
      if (code === 'proxy_auth_required') return
      denials.set(`${code} ${url}`, { url, origin, code, reason })
    },
    onRefusedWrite(refusal) {
      const refused = keptRefusal(refusal)
      const { origin, pathname } = new URL(refused.url)
      const key = `${refused.refusedBy} ${refused.code} ${origin}${pathname}`
      if (refused.lostSignIn || kept.get(key)?.lostSignIn !== true) kept.set(key, refused)
    },
    onRefusedHop(hop) {
      const key = `${hop.url.origin}${hop.url.pathname}`
      if (hop.carriesSecret || !hops.has(key)) hops.set(key, hop)
    },
    checkpoint() {
      const denialsBefore = [...denials]
      const hopsBefore = [...hops]
      const keptBefore = new Map(kept)
      return () => {
        for (const [key, refused] of kept)
          kept.set(key, keptBefore.get(key) ?? { ...refused, lostSignIn: false })
        denials.clear()
        for (const [key, denial] of denialsBefore) denials.set(key, denial)
        hops.clear()
        for (const [key, hop] of hopsBefore) hops.set(key, hop)
      }
    },
    unresolvedNavigation() {
      const hop = [...hops.values()].find(({ unresolvedNavigation }) => unresolvedNavigation)
      return hop === undefined ? null : { url: hop.url, observed: 'host_unresolved' }
    },
    blockedRequests(secrets) {
      const present = secrets.filter(secret => secret.length > 0)
      const redacted = (reason: string): string =>
        present.reduce((out, secret) => out.replaceAll(secret, '[redacted]'), reason)
      const stopped = [...hops.values()].map((hop): SignInBlockedRequest => {
        const { url, resourceType, reason, refusedBy, carriesSecret, overHttps } = hop
        const needed = carriesSecret || (overHttps && canStopSignIn(resourceType))
        return {
          ...{ resourceType, url: sanitizedOriginPath(url.href), code: 'scope_denied' },
          ...{ reason: redacted(reason), needed, refusedBy },
        }
      })
      const refused = [
        ...[...denials.values()].map(denial => ({
          ...{ ...denial, lostSignIn: true, refusedBy: 'kovo' as const },
        })),
        ...kept.values(),
      ]
      const denied = refused.map((denial): SignInBlockedRequest => {
        // Fail closed: only a request the page announced can attest that the refusal took something it needed.
        const [first] = coveredRequests(refusalScope(denial), resourceTypes)
        const resourceType = first?.resourceType ?? null
        return {
          resourceType,
          url: sanitizedOriginPath(first?.url ?? denial.url),
          code: denial.code,
          reason: redacted(denial.reason),
          needed: denial.lostSignIn && resourceType !== null && canStopSignIn(resourceType),
          refusedBy: denial.refusedBy,
        }
      })
      // The request that handed over the secret is the sign-in itself, so it is said first.
      return [...stopped.filter(b => b.needed), ...denied, ...stopped.filter(b => !b.needed)]
    },
  }
}

/** Chromium's presentational resource types (CDP `Network.ResourceType`) never decide whether a sign-in works. */
export function canStopSignIn(resourceType: string): boolean {
  switch (resourceType) {
    case 'image':
    case 'font':
    case 'media':
    case 'stylesheet':
      return false
    default:
      return true
  }
}

/**
 * Why the sign-in failed when Kovo itself refused a request the page needs, or null when it did not. An error answer
 * from the app or its identity provider is the cause instead: the sign-in got that far. The address never stands right
 * before a colon: `token: …` reads as a credential to every redactor downstream, which would then hide the path.
 */
export function blockedSignInReason(
  blocked: readonly SignInBlockedRequest[],
  errorResponses: readonly SignInErrorResponse[],
): string | null {
  if (errorResponses.length > 0) return null
  const needed = blocked.filter(b => b.needed)
  const [first] = needed
  if (first === undefined) return null
  const more = needed.length > 1 ? `, and ${needed.length - 1} more` : ''
  const reason = first.reason.endsWith('.') ? first.reason.slice(0, -1) : first.reason
  const lost = (): string => {
    const what = first.resourceType === 'script' ? 'a script' : 'a request'
    const path = first.url === null ? 'an unknown address' : new URL(first.url).pathname
    return `Kovo blocked ${what} the sign-in page needs, ${path} (${reason}${more}). This is a Kovo problem, not your URL.`
  }
  switch (first.refusedBy) {
    case 'origin_limit':
      return (
        `Kovo did not let the sign-in page send the credentials to ${first.url ?? 'an unknown address'} because this ` +
        'account may not sign in at that origin. The app never got them.'
      )
    case 'redirect_address':
      // A script that moved is one the page lacks; the sign-in itself went nowhere.
      if (first.resourceType === 'script') return lost()
      return (
        `Kovo did not follow a redirect of the sign-in to ${first.url ?? 'an unknown address'} because of that ` +
        `address (${reason}${more}).`
      )
    case 'kovo':
    case 'write_gate':
      return lost()
    default:
      return assertNever(first.refusedBy)
  }
}
