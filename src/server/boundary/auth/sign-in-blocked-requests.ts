/**
 * The requests of a sign-in browser that Kovo's own egress proxy refused. A sign-in page whose script Kovo refused
 * renders no form, which looks exactly like a wrong sign-in URL: naming the refused request tells the two apart.
 * Secret-free: `origin + pathname` only, and every vault secret is redacted out of the proxy's reason.
 */
import type { EgressDenyCode } from '../egress/gateway.ts'
import type { SignInErrorResponse } from './login-observation.ts'
import type { PlaywrightPageLike } from './browser-session-auth-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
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
  /** Losing it can stop the sign-in (a script or an API call), not only change how the page looks. */
  readonly needed: boolean
}

interface ProxyDenial {
  readonly url: string
  readonly origin: string
  readonly code: EgressDenyCode
  readonly reason: string
}

/** One sign-in's refused requests: the proxy reports each denial, the page tells what kind of resource it was. */
export interface SignInBlockRecorder {
  attach(page: PlaywrightPageLike): void
  onDenied(denial: ProxyDenial): void
  /** Returns a call that forgets every refusal recorded since: those of a control the sign-in did not go through. */
  checkpoint(): () => void
  blockedRequests(secrets: readonly string[]): SignInBlockedRequest[]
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
    checkpoint() {
      const kept = [...denials]
      return () => {
        denials.clear()
        for (const [key, denial] of kept) denials.set(key, denial)
      }
    },
    blockedRequests(secrets) {
      const present = secrets.filter(secret => secret.length > 0)
      return [...denials.values()].map(denial => {
        // Fail closed: only a request the page announced can attest that the refusal took something it needed.
        const [first] = coveredRequests(refusalScope(denial), resourceTypes)
        const resourceType = first?.resourceType ?? null
        return {
          resourceType,
          url: sanitizedOriginPath(first?.url ?? denial.url),
          code: denial.code,
          reason: present.reduce(
            (out, secret) => out.replaceAll(secret, '[redacted]'),
            denial.reason,
          ),
          needed: resourceType !== null && canStopSignIn(resourceType),
        }
      })
    },
  }
}

/** Chromium's presentational resource types (CDP `Network.ResourceType`) never decide whether a sign-in works. */
function canStopSignIn(resourceType: string): boolean {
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
 * from the app or its identity provider is the cause instead: the sign-in got that far.
 */
export function blockedSignInReason(
  blocked: readonly SignInBlockedRequest[],
  errorResponses: readonly SignInErrorResponse[],
): string | null {
  if (errorResponses.length > 0) return null
  const needed = blocked.filter(b => b.needed)
  const [first] = needed
  if (first === undefined) return null
  const what = first.resourceType === 'script' ? 'a script' : 'a request'
  const path = first.url === null ? 'unknown address' : new URL(first.url).pathname
  const more = needed.length > 1 ? `, and ${needed.length - 1} more` : ''
  const reason = first.reason.endsWith('.') ? first.reason.slice(0, -1) : first.reason
  return `Kovo blocked ${what} the sign-in page needs (${path}: ${reason}${more}): this is a Kovo problem, not your URL.`
}
