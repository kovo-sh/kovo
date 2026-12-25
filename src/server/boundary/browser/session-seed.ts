/**
 * What a scoped browser context is seeded with of a persona's session, and how an open page follows the broker jar.
 *
 * A Mode 1 context gets the client-readable state alone: the cookies `document.cookie` may show, web storage and
 * IndexedDB. `HttpOnly` cookies and auth headers never enter Chromium; the request broker puts them on the wire.
 */
import { recordedCookieAdmitsHost } from '../../core/http/cookie-scope.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { NamedSecret } from '../../redact.ts'
import { secureCookieRidesTo } from '../custody/lab-cookie-origin.ts'
import { canonicalOrigin, type CustodyCookie } from '../custody/persona-session-snapshot.ts'
import {
  custodyCookieOfRecord,
  playwrightCookieOf,
  sessionStorageInitScript,
} from '../custody/session-snapshot-codec.ts'
import { frameForSessionOrigin, isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import type {
  PlaywrightStorageCookie,
  PlaywrightStorageState,
  ResolvedPersona,
} from '../custody/vault-types.ts'
import { asPageCookie } from '../transport/broker-jar-cookies.ts'
import type { ClearedCookieSlot, JarRotationDelta } from '../transport/broker-jar-types.ts'
import type { Grant, RequestBroker } from '../transport/broker.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { HardenedBrowserContextOptions } from './launch.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import type { BrowserRequestGuard } from './wire-tap-request-guard.ts'
import type { WireTapBrokerScope } from './wire-tap.ts'

/**
 * Strictly filter bundle cookies to those applicable to `targetOrigin` (H9):
 * - Host-only cookies (no leading `.`) require exact hostname match.
 * - Domain cookies (leading `.`) require domain or subdomain match (never IP suffix matches).
 * - `Secure` cookies are never hydrated onto untrustworthy origins (plain `http:` off loopback).
 */
export function filterCookiesForOrigin(
  cookies: readonly BrowserSeedCookie[],
  targetOrigin: string,
): BrowserSeedCookie[] {
  let parsed: URL
  try {
    parsed = new URL(targetOrigin)
  } catch {
    return []
  }
  const trustworthy = isTrustworthyCookieOrigin(parsed)
  return cookies.filter(
    cookie =>
      cookie.name !== '' &&
      !(cookie.secure && !trustworthy) &&
      recordedCookieAdmitsHost(cookie.domain.trim(), parsed.hostname),
  )
}

/**
 * `cookie` as Playwright's `addCookies` / `storageState` takes it on `origin`; `null` once it expired. `SameSite=None`
 * without `Secure` is repaired, since Chromium otherwise rejects the WHOLE batch: marked `Secure` on a trustworthy
 * origin (`https:` / loopback), downgraded to `Lax` elsewhere.
 */
export function pageCookieOf(
  cookie: CustodyCookie,
  origin: string,
  nowMs = Date.now(),
): PlaywrightStorageCookie | null {
  if (cookie.lifetime.kind === 'until' && cookie.lifetime.at <= nowMs) return null
  const { partitioned: _p, issuedSameSite: _i, ...seed } = playwrightCookieOf(cookie)
  if (seed.sameSite !== 'None' || seed.secure) return seed
  const url = URL.parse(origin)
  return url !== null && isTrustworthyCookieOrigin(url)
    ? { ...seed, secure: true }
    : { ...seed, sameSite: 'Lax' }
}

/** The client-readable state of one persona a Mode 1 context opens with. */
export interface ClientReadableSeed {
  readonly storageState: PlaywrightStorageState
  /** Seeds `sessionStorage`, which `storageState` cannot carry; `null` when the session holds none. */
  readonly initScript: string | null
}

/** Nothing to seed: an anonymous page, or a persona whose session a page cannot read. */
export const EMPTY_SEED: ClientReadableSeed = {
  storageState: { cookies: [], origins: [] },
  initScript: null,
}

/**
 * Project a persona's live session to the state its own pages could read, on its allowlisted origins the visit may
 * reach. The broker jar wins over the session's own cookies: a live jar cookie replaces one, a cleared slot drops it.
 */
export function projectClientReadableState(input: {
  readonly persona: Pick<ResolvedPersona, 'session' | 'originAllowlist' | 'headerName'> | undefined
  readonly jarDeltaOf: (origin: string) => JarRotationDelta
  readonly canRead: (origin: string) => boolean
}): ClientReadableSeed {
  const { persona } = input
  if (persona === undefined) return EMPTY_SEED
  const cookies = new Map<string, PlaywrightStorageCookie>()
  const slotOf = (slot: ClearedCookieSlot) => JSON.stringify([slot.name, slot.domain, slot.path])
  const admit = (cookie: CustodyCookie, origin: string) => {
    const seed = pageCookieOf(cookie, origin)
    if (seed) cookies.set(slotOf(seed), seed)
  }
  const origins: PlaywrightStorageState['origins'] = []
  const sessionStorage = new Map<string, Readonly<Record<string, string>>>()
  for (const entry of persona.originAllowlist) {
    const origin = canonicalOrigin(entry)
    if (origin === null || !input.canRead(origin)) continue
    const url = new URL(origin)
    for (const record of persona.session?.bundle?.cookies ?? []) {
      if (record.httpOnly || !recordedCookieAdmitsHost(record.domain, url.hostname)) continue
      if (secureCookieRidesTo(record, url))
        admit(asPageCookie(custodyCookieOfRecord(record), url), origin)
    }
    const { cleared, live } = input.jarDeltaOf(origin)
    for (const slot of cleared) cookies.delete(slotOf(slot))
    for (const cookie of live) admit(cookie, origin)
    const { originAllowlist, headerName } = persona
    const storage = frameForSessionOrigin(persona.session, originAllowlist, entry, headerName)
    const { localStorage, indexedDB, sessionStorage: tab } = storage?.storage ?? {}
    if (tab) sessionStorage.set(origin, tab)
    if (!localStorage && !indexedDB) continue
    origins.push({
      origin,
      localStorage: Object.entries(localStorage ?? {}).map(([name, value]) => ({ name, value })),
      ...(indexedDB ? { indexedDB } : {}),
    })
  }
  return {
    storageState: { cookies: [...cookies.values()], origins },
    initScript: sessionStorageInitScript(sessionStorage),
  }
}

/** The seed of one scoped page: its persona's client-readable state, or nothing for a credential-less page. */
export function pageSeedOf(
  broker: Pick<RequestBroker, 'jarRotationDeltaForBrowser'>,
  grant: Grant,
  page: {
    readonly persona: string | undefined
    readonly scope: Omit<WireTapBrokerScope, 'csrfBind' | 'traceId'>
    readonly requestGuard: BrowserRequestGuard
  },
): ClientReadableSeed {
  const { persona, scope, requestGuard } = page
  // The wire tap's own rule: a host control hop outside a phase fork carries no page-set credential.
  const isControl = scope.sessionGroupRole === 'control' && scope.forkFromRound === undefined
  if (persona === undefined || isControl) return EMPTY_SEED
  return projectClientReadableState({
    persona: grant.personas?.get(persona),
    // A guarded visit binds no broker jar (`brokerScopeOf`), so its page never observes one either.
    jarDeltaOf: origin =>
      requestGuard.kind === 'guarded'
        ? { cleared: [], live: [] }
        : broker.jarRotationDeltaForBrowser({ persona, ...scope }, origin, grant),
    canRead: origin => grant.canRead(origin),
  })
}

/** Hardened BrowserContext options shared by every scoped context (pooled and isolated). */
export function scopedContextOptions(
  proxy: EgressLoopbackProxy['proxyConfig'],
  userAgent: string,
): HardenedBrowserContextOptions {
  return {
    ignoreHTTPSErrors: false,
    javaScriptEnabled: true,
    bypassCSP: false,
    serviceWorkers: 'block' as const,
    proxy,
    userAgent,
  }
}

/** Context options that open the context on `seed`. */
export const seededContextOptions = (
  options: HardenedBrowserContextOptions,
  { storageState }: ClientReadableSeed,
): HardenedBrowserContextOptions =>
  storageState.cookies.length + storageState.origins.length > 0
    ? { ...options, storageState }
    : options

/**
 * Whether a page request would replay a refresh token out of its seeded web storage: a script-issued write to an
 * endpoint the persona's sign-in saw mint its credentials. Such a token is often single-use, and a disposable page that
 * spends it signs the persona out; only the host's own refresher (`refreshBrowserSession`) may. A read of the same
 * endpoint, a page navigation, and a session that keeps nothing in web storage are never refused.
 */
export function spendsPersonaRefresh(
  persona: Pick<ResolvedPersona, 'custodyManifest' | 'session'> | undefined,
  request: { readonly method: string; readonly url: URL; readonly resourceType: string },
): boolean {
  const { method, url, resourceType } = request
  if (isBodilessReadMethod(method) || resourceType === 'document') return false
  const holdsWebStorage = Object.keys(persona?.session?.bundle?.storageByOrigin ?? {}).length > 0
  return (
    holdsWebStorage &&
    (persona?.custodyManifest?.refreshTuples ?? []).some(
      tuple =>
        tuple.method === method && tuple.origin === url.origin && tuple.path === url.pathname,
    )
  )
}

/** Context cookie writers of a Playwright context. */
export interface CookieMirrorContext {
  addCookies?(cookies: BrowserSeedCookie[]): Promise<void>
  clearCookies?(filter?: { name: string; domain: string; path: string }): Promise<void>
}

/** The jar cookies' values as redaction entries. */
export const jarMirrorSecrets = ({ live }: JarRotationDelta): NamedSecret[] =>
  live
    .filter(({ value }) => value.length >= 6)
    .map(({ name, value }) => ({ value, placeholder: `[redacted:cookie:${name}]` }))

/**
 * Bring an open context in line with the broker jar: the slots the server cleared go by exact name, domain and path (a
 * sibling path or subdomain keeps its own), then the live page-readable cookies are set.
 */
export async function mirrorJarDelta(
  context: CookieMirrorContext,
  { cleared, live }: JarRotationDelta,
  origin: string,
): Promise<void> {
  for (const { name, domain, path } of cleared) await context.clearCookies?.({ name, domain, path })
  const seeds = live.flatMap(cookie => pageCookieOf(cookie, origin) ?? [])
  if (seeds.length > 0) await context.addCookies?.(seeds)
}
