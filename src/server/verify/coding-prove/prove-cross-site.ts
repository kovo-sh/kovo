/**
 * `kovo.crossSite(routes?)` (`layer: verify`): the host-brokered Mode 2 virtual cross-site origin primitive.
 *
 *   const xs = await kovo.crossSite({ '/': '<form method="POST" action="...">...</form><script>...</script>' })
 *   const page = await xs.newPage(owner) // isolated Chromium context with ONLY owner's target cookies
 *   await page.goto(xs.origin)
 *   const cb = await xs.waitForRequest('/cb') // replay-aware capture (default 200 OK for every path)
 *
 * `kovo.crossSite.submitForm(user, opts)` and `kovo.crossSite.ws(user, opts)` (`prove-cross-site-transport.ts`) drive one
 * page each on an origin the round shares between them: a proof's control and probe must come from ONE origin.
 *
 * Custody: mint handles in static route bodies and headers are substituted host-side after a forged-handle check;
 * values carrying a host redaction placeholder (`[redacted:`) or a `user.secret(...)` vault placeholder fail closed
 * (a cross-site page never holds a principal's vault secrets or redacted tokens). Every string leaving captured
 * requests or live pages is masked back to handles. Every opened origin and page closes deterministically on round exit.
 */
import { isRegExp } from 'node:util/types'
import { assertNever } from '../../../shared/run-status.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type {
  CrossSiteCapturedRequest,
  CrossSiteServedRoute,
} from '../../boundary/browser/cross-site-origin-server.ts'
import type { CrossSiteNonceArming } from '../../boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteWireExchange } from '../../core/ports/browser-witness.ts'
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { scopedBrowserHref, type ProveBrowserCustody } from './prove-browser.ts'
import type { CrossSitePageRecord } from './prove-cross-site-round-records.ts'
import {
  crossSiteTransports,
  type CrossSiteTransportDeps,
  type KovoCrossSiteTransports,
} from './prove-cross-site-transport.ts'
import { enrolDiffArmCrossSitePage } from './prove-diff.ts'
import { countPrimitiveCall, type ChoreographyDeps } from './prove-exchange-scope.ts'
import { hopUniverseKeyOf } from './prove-fork-universe.ts'
import type { RoundCrossSitePort } from './prove-host-port-seams.ts'
import type { NonceRecipient } from './prove-handle-subst.ts'
import { openPageIoRound, pageIoOf, type PageIoDeps } from './prove-playwright-page-io.ts'
import { PLAYWRIGHT_DEFAULT_TIMEOUT_MS } from './prove-playwright-page-wait-url.ts'
import {
  crossSiteActionCustody,
  pageOf,
  type KovoPage,
  type PageRegistry,
} from './prove-playwright-page.ts'
import { timeoutOf } from './prove-playwright-page-call.ts'
import { assertNoForgedMintHandle, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  holdsSecretPlaceholder,
  type SecretPlaceholderCustody,
} from './prove-secret-placeholders.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const USAGE =
  "const xs = await kovo.crossSite({ '/': '<form ...>' }); const page = await xs.newPage(owner); " +
  "await page.goto(xs.origin); const req = await xs.waitForRequest('/cb')"
const REDACTED_MARKER = '[redacted:'
const ROUTE_KEYS = ['status', 'headers', 'body', 'contentType'] as const

type KovoCrossSiteCapturedBody =
  | { readonly body: string; readonly bodyTruncated: false }
  | { readonly body: string; readonly bodyTruncated: true }

/** Masked request captured by the host virtual cross-site origin server. */
export type KovoCrossSiteRequest = KovoCrossSiteCapturedBody & {
  readonly method: string
  readonly url: string
  readonly path: string
  readonly query: Readonly<Record<string, string>>
  readonly headers: HeaderBag
}

/** Script-facing virtual cross-site origin returned by `kovo.crossSite(routes?)`. */
export interface KovoCrossSiteOrigin {
  readonly origin: string
  readonly newPage: (user?: unknown) => Promise<KovoPage>
  readonly waitForRequest: (matcher?: unknown, options?: unknown) => Promise<KovoCrossSiteRequest>
  readonly requests: () => readonly KovoCrossSiteRequest[]
  readonly close: () => Promise<void>
}

export interface KovoCrossSiteDeps extends Pick<
  ChoreographyDeps,
  'gate' | 'callScript' | 'onCounter'
> {
  readonly port: RoundCrossSitePort
  readonly targetOrigin: string
  readonly allowedOrigins: readonly string[]
  /** `ProveHostCore.uncoveredOrigins`: only the text of a refusal reads them. */
  readonly uncoveredOrigins: ReadonlySet<string>
  /** Whether `id` is a known persona id of this round (excluding `'anonymous'`). */
  readonly hasPersona: (id: string) => boolean
  readonly custody: Pick<ProveBrowserCustody, 'resolveUrl' | 'resolveText' | 'resolveMatcher'>
  readonly mask: (text: string) => string
  readonly secrets: SecretPlaceholderCustody
  readonly signal: AbortSignal
  readonly emitCounter: (name: string, delta?: number) => void
  readonly onOriginOpened: (close: () => Promise<void>) => void
  readonly onPageOpened: (record: CrossSitePageRecord) => void
  /** The round's latest host-minted `browserExecNonce` (every `xs.newPage` page is auto-armed with it). */
  readonly sinkNonce: () => CrossSiteNonceArming
  /** The round's one page counter (`roundLiveEntry`), which `user.newPage()` pages enter through too. */
  readonly liveEntry: PageIoDeps['liveEntry']
}

const misuse = (
  problem: string,
  code: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.crossSite: ${problem}`, USAGE, code)

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !isRegExp(v)

/** Whatever a cross-site origin serves or its pages receive is out of every persona's hands. */
const CROSS_SITE_PAGE: NonceRecipient = Object.freeze({ kind: 'cross_site_page' })

function resolveCrossSiteText(
  raw: string,
  what: string,
  deps: Pick<KovoCrossSiteDeps, 'custody' | 'secrets'>,
): string {
  assertNoForgedMintHandle(raw, what)
  return withoutSecrets(deps.custody.resolveText(raw, CROSS_SITE_PAGE), what, deps)
}

/** `resolved` itself, refused when it holds a secret no cross-site page may receive. */
function withoutSecrets(
  resolved: string,
  what: string,
  deps: Pick<KovoCrossSiteDeps, 'secrets'>,
): string {
  if (resolved.includes(REDACTED_MARKER))
    throw misuse(
      `${what} carries a host-redacted secret: a cross-site page never holds victim tokens`,
    )
  if (holdsSecretPlaceholder(deps.secrets, resolved))
    throw misuse(
      `${what} carries a user.secret() placeholder: a cross-site page never holds vault secrets`,
      'secret_foreign_origin',
    )
  return resolved
}

function normalizeRouteEntry(
  pathKey: string,
  raw: unknown,
  deps: Pick<KovoCrossSiteDeps, 'custody' | 'secrets'>,
): CrossSiteServedRoute {
  if (typeof raw === 'string') {
    return {
      status: 200,
      headerEntries: [['content-type', 'text/html; charset=utf-8']],
      body: resolveCrossSiteText(raw, `route ${pathKey}`, deps),
    }
  }
  if (!isPlainObject(raw))
    throw misuse(
      `route "${pathKey}" must be an HTML string or { status?, headers?, body?, contentType? }`,
    )
  for (const key of Object.keys(raw)) {
    if (!(ROUTE_KEYS as readonly string[]).includes(key))
      throw misuse(
        `route "${pathKey}": unknown option "${key}" (allowed: ${ROUTE_KEYS.join(', ')})`,
      )
  }
  const status = raw.status === undefined ? 200 : raw.status
  if (typeof status !== 'number' || !Number.isInteger(status) || status < 100 || status > 599)
    throw misuse(`route "${pathKey}": status must be an HTTP status integer (100..599)`)
  const headerMap = new Map<string, string>()
  if (raw.headers !== undefined) {
    if (!isPlainObject(raw.headers))
      throw misuse(`route "${pathKey}": headers must be a plain object of strings`)
    for (const [k, v] of Object.entries(raw.headers)) {
      if (typeof v !== 'string') throw misuse(`route "${pathKey}": header "${k}" must be a string`)
      headerMap.set(k, resolveCrossSiteText(v, `route ${pathKey} header ${k}`, deps))
    }
  }
  if (raw.contentType !== undefined) {
    if (typeof raw.contentType !== 'string')
      throw misuse(`route "${pathKey}": contentType must be a string`)
    const ct = resolveCrossSiteText(raw.contentType, `route ${pathKey} contentType`, deps)
    if (![...headerMap.keys()].some(k => k.toLowerCase() === 'content-type'))
      headerMap.set('content-type', ct)
  }
  const headerEntries: (readonly [string, string])[] = [...headerMap.entries()]
  const body =
    raw.body === undefined
      ? ''
      : typeof raw.body === 'string'
        ? resolveCrossSiteText(raw.body, `route ${pathKey} body`, deps)
        : (() => {
            throw misuse(`route "${pathKey}": body must be a string`)
          })()
  return { status, headerEntries, body }
}

function normalizeRoutes(
  raw: unknown,
  deps: Pick<KovoCrossSiteDeps, 'custody' | 'secrets'>,
): ReadonlyMap<string, CrossSiteServedRoute> {
  if (raw === undefined) return new Map()
  if (!isPlainObject(raw))
    throw misuse('routes must be a plain object mapping "/path" to a string or route object')
  const map = new Map<string, CrossSiteServedRoute>()
  for (const [pathKey, entry] of Object.entries(raw)) {
    if (!pathKey.startsWith('/') || pathKey.includes('?') || pathKey.includes('#'))
      throw misuse(`route key "${pathKey}" must be a pathname starting with "/" (no query or hash)`)
    const path = resolveCrossSiteText(pathKey, `route key ${pathKey}`, deps)
    map.set(path, normalizeRouteEntry(pathKey, entry, deps))
  }
  return map
}

function resolvePagePersona(raw: unknown, hasPersona: (id: string) => boolean): string | null {
  if (raw === undefined) return null
  if (typeof raw === 'string') {
    if (raw === ANONYMOUS_PERSONA) return null
    if (!hasPersona(raw)) throw misuse(`unknown persona "${raw}"`)
    return raw
  }
  if (typeof raw === 'object' && raw !== null) {
    const id = Reflect.get(raw, 'id')
    const authenticated = Reflect.get(raw, 'authenticated')
    if (typeof id === 'string') {
      if (id === ANONYMOUS_PERSONA || authenticated === false) return null
      if (!hasPersona(id)) throw misuse(`unknown persona "${id}"`)
      return id
    }
  }
  throw misuse('newPage(user?) expects a kovo.users entry, persona id, or undefined (anonymous)')
}

function maskCapturedBody(
  captured: CrossSiteCapturedRequest['capturedBody'],
  mask: (t: string) => string,
): KovoCrossSiteCapturedBody {
  switch (captured.kind) {
    case 'complete':
      return { body: mask(captured.text), bodyTruncated: false }
    case 'truncated':
      return { body: mask(captured.text), bodyTruncated: true }
    default:
      return assertNever(captured, 'CrossSiteCapturedBody')
  }
}

function maskCapturedRequest(
  req: CrossSiteCapturedRequest,
  mask: (t: string) => string,
): KovoCrossSiteRequest {
  const queryMap = new Map<string, string>()
  for (const [k, v] of req.searchParams) queryMap.set(mask(k), mask(v))
  const headerMap = new Map<string, string>()
  for (const [k, v] of req.headerEntries) headerMap.set(k, mask(v))
  return Object.freeze({
    method: req.method,
    url: mask(req.url),
    path: mask(req.path),
    query: Object.freeze(Object.fromEntries(queryMap)),
    headers: Object.freeze(Object.fromEntries(headerMap)),
    ...maskCapturedBody(req.capturedBody, mask),
  })
}

/** Synthesize a read-only `KovoResponse`-shaped view of a cross-site `kovo.control` / `kovo.probe` arm. */
export function crossSiteDiffResponseView(
  ex: CrossSiteWireExchange | null,
  mask: (t: string) => string,
): unknown {
  const status = ex?.status ?? 0
  const ok = status >= 200 && status < 300
  const headerMap = new Map<string, string>()
  if (ex?.responseHeaders.kind === 'lossless') {
    for (const line of ex.responseHeaders.lines) {
      const key = line.name.toLowerCase()
      const val = mask(line.value)
      const prev = headerMap.get(key)
      headerMap.set(key, prev !== undefined ? `${prev}, ${val}` : val)
    }
  }
  const location = headerMap.get('location') ?? null
  const headers = Object.freeze({
    ...Object.fromEntries(headerMap),
    get: (name: string) => headerMap.get(name.toLowerCase()) ?? null,
    has: (name: string) => headerMap.has(name.toLowerCase()),
    forEach: (cb: (value: string, name: string) => void) => {
      for (const [k, v] of headerMap) cb(v, k)
    },
    entries: () => [...headerMap.entries()] as [string, string][],
    keys: () => [...headerMap.keys()],
    values: () => [...headerMap.values()],
  })
  return Object.freeze({
    status,
    ok,
    headers,
    body: '',
    text: '',
    bodyTruncated: false,
    exchangeId: '',
    location,
    cookies: Object.freeze({}),
    header: (name: string) => headerMap.get(name.toLowerCase()),
    json: () => undefined,
    match: () => null,
    input: () => null,
    meta: () => null,
  })
}

/** `kovo.crossSite`: opens an origin when called, and carries the one-call transports. */
export type KovoCrossSiteApi = ((routes?: unknown) => Promise<KovoCrossSiteOrigin>) &
  KovoCrossSiteTransports

/** An open origin with the host's own hold on its route table. */
interface OpenedCrossSite {
  readonly xs: KovoCrossSiteOrigin
  readonly serve: (routes: ReadonlyMap<string, CrossSiteServedRoute>) => void
}

/** `kovo.crossSite(routes?) => Promise<KovoCrossSiteOrigin>` and its transports: see the module doc. */
export function kovoCrossSiteApi(deps: KovoCrossSiteDeps): KovoCrossSiteApi {
  /**
   * Checks the routes now; the returned op opens the origin, inside a gated call. It resolves on the host: a gated
   * promise belongs to the script realm, so a later host await of it, once settled, would never resume.
   */
  const openingOf = (routesArg?: unknown): (() => Promise<OpenedCrossSite>) => {
    const routesFn =
      typeof routesArg === 'function' ? (routesArg as (...args: unknown[]) => unknown) : null
    const staticRoutes = routesFn === null ? normalizeRoutes(routesArg, deps) : null
    return async () => {
      if (deps.port.kind === 'unavailable')
        throw new Error(`cross_site_unavailable: ${deps.port.reason}`)
      const port = deps.port
      const opened = await port.open({
        targetOrigin: deps.targetOrigin,
        signal: deps.signal,
      })
      if (opened.kind === 'unavailable') throw new Error(`cross_site_unavailable: ${opened.reason}`)

      const round = openPageIoRound()
      const pageDeps: PageIoDeps = {
        custody: deps.custody,
        mask: deps.mask,
        secrets: deps.secrets,
        origin: opened.origin,
        origins: [opened.origin, deps.targetOrigin, ...deps.allowedOrigins],
        uncoveredOrigins: deps.uncoveredOrigins,
        gate: deps.gate,
        callScript: deps.callScript,
        emitCounter: deps.emitCounter,
        liveEntry: deps.liveEntry,
      }
      const io = pageIoOf(pageDeps, round, CROSS_SITE_PAGE)

      let servedRoutes: ReadonlyMap<string, CrossSiteServedRoute> = new Map()
      const serve = (routes: ReadonlyMap<string, CrossSiteServedRoute>): void => {
        servedRoutes = routes
        opened.setRoutes(routes)
      }
      const consumed = new Set<CrossSiteCapturedRequest>()
      const pendingWaiters = new Set<(err: Error) => void>()
      let closed = false

      const matchRequest = async (
        matcher: unknown,
        req: KovoCrossSiteRequest,
      ): Promise<boolean> => {
        if (matcher === undefined) return true
        if (typeof matcher === 'string') {
          // `req` is the masked view, so the script's own handle spelling is what it holds.
          const needle = matcher
          assertNoForgedMintHandle(needle, 'waitForRequest matcher')
          return req.path === needle || req.url === needle || req.url.includes(needle)
        }
        if (isRegExp(matcher)) return matcher.test(req.url)
        if (typeof matcher === 'function') {
          const fn = matcher as (...a: unknown[]) => unknown
          return Boolean(unboxRealmValue(await deps.callScript(fn, [req])))
        }
        throw misuse('waitForRequest matcher must be a string, RegExp, function, or undefined')
      }

      const closeOrigin = async (): Promise<void> => {
        if (closed) return
        closed = true
        const err = misuse(
          'cross-site origin closed while waitForRequest was pending',
          'live_page_round_ended',
        )
        for (const cancel of [...pendingWaiters]) cancel(err)
        pendingWaiters.clear()
        try {
          await opened.close()
        } finally {
          round.dispose()
        }
      }
      // Register-close-before-await: the round owns the origin's closer BEFORE the script's routes function runs, so a
      // routes call that never settles (or throws) still has its origin closed by the round teardown.
      deps.onOriginOpened(closeOrigin)
      try {
        if (routesFn !== null) {
          const evaluated = unboxRealmValue(await deps.callScript(routesFn, [opened.origin]))
          if (closed) throw misuse('cross-site origin is closed', 'live_page_round_ended')
          serve(normalizeRoutes(evaluated, deps))
        } else if (staticRoutes !== null && staticRoutes.size > 0) {
          serve(staticRoutes)
        }
      } catch (err) {
        await closeOrigin()
        throw err
      }

      const registry: PageRegistry = {
        track: (persona, live, root, custody) =>
          pageOf(live, persona, io, registry, { root, custody }),
      }

      const newPage = (user?: unknown): Promise<KovoPage> => {
        const persona = resolvePagePersona(user, deps.hasPersona)
        return deps.gate(async () => {
          const session = await opened.newPage(persona, deps.signal, deps.sinkNonce())
          const custody = crossSiteActionCustody()
          const page = registry.track(persona ?? ANONYMOUS_PERSONA, session.page, true, custody)
          const recorded = servedRoutes
          const record: CrossSitePageRecord = {
            origin: opened.origin,
            targetOrigin: opened.targetOrigin,
            dial: opened.dial,
            session,
            actions: () => custody.actions(),
            twinReplay: {
              routes: recorded,
              replay: async (signal, run) => {
                const fresh = await port.open({ targetOrigin: deps.targetOrigin, signal })
                if (fresh.kind === 'unavailable')
                  throw new Error(`cross_site_unavailable: ${fresh.reason}`)
                try {
                  return await run({
                    origin: fresh.origin,
                    setRoutes: routes => fresh.setRoutes(routes),
                    newPage: arming => fresh.newPage(persona, signal, arming),
                  })
                } finally {
                  await fresh.close()
                }
              },
            },
          }
          deps.onPageOpened(record)
          return enrolDiffArmCrossSitePage(page, record)
        })
      }

      const waitForRequest = (
        matcher?: unknown,
        options?: unknown,
      ): Promise<KovoCrossSiteRequest> => {
        if (
          matcher !== undefined &&
          typeof matcher !== 'string' &&
          !isRegExp(matcher) &&
          typeof matcher !== 'function'
        ) {
          throw misuse('waitForRequest matcher must be a string, RegExp, function, or undefined')
        }
        if (isPlainObject(options) && Object.hasOwn(options, 'timeoutMs'))
          throw misuse("crossSite.waitForRequest uses Playwright's { timeout } (ms), not timeoutMs")
        const timeout =
          timeoutOf(options, 'crossSite.waitForRequest').timeout ?? PLAYWRIGHT_DEFAULT_TIMEOUT_MS
        return deps.gate(async () => {
          // Replay-aware: match already-captured unconsumed requests first.
          for (const raw of opened.requests()) {
            if (consumed.has(raw)) continue
            const masked = maskCapturedRequest(raw, io.mask)
            if (await matchRequest(matcher, masked)) {
              consumed.add(raw)
              return masked
            }
          }
          if (closed) throw misuse('cross-site origin is closed', 'live_page_round_ended')
          return await new Promise<KovoCrossSiteRequest>((resolve, reject) => {
            let settled = false
            const cleanup = (): void => {
              clearTimeout(timer)
              unsub()
              pendingWaiters.delete(fail)
              deps.signal.removeEventListener('abort', onAbort)
            }
            const fail = (err: Error): void => {
              if (settled) return
              settled = true
              cleanup()
              reject(err)
            }
            const onAbort = (): void =>
              fail(
                misuse(
                  'round aborted while waiting for cross-site request',
                  'live_page_round_ended',
                ),
              )
            // Playwright semantics: `timeout: 0` disables the timeout; abort/close still settle it.
            const timer =
              timeout === 0
                ? undefined
                : setTimeout(
                    () =>
                      fail(
                        misuse(`waitForRequest timed out after ${timeout}ms`, 'live_page_timeout'),
                      ),
                    timeout,
                  )
            const unsub = opened.onRequest(raw => {
              if (settled || consumed.has(raw)) return
              const masked = maskCapturedRequest(raw, io.mask)
              void matchRequest(matcher, masked).then(
                matched => {
                  if (settled || !matched || consumed.has(raw)) return
                  consumed.add(raw)
                  settled = true
                  cleanup()
                  resolve(masked)
                },
                err => fail(err instanceof Error ? err : new Error(String(err))),
              )
            })
            pendingWaiters.add(fail)
            deps.signal.addEventListener('abort', onAbort, { once: true })
          })
        })
      }

      const requests = (): readonly KovoCrossSiteRequest[] =>
        Object.freeze(opened.requests().map(r => maskCapturedRequest(r, io.mask)))

      const xs = Object.freeze({
        origin: opened.origin,
        newPage,
        waitForRequest,
        requests,
        close: () => deps.gate(() => closeOrigin()),
      })
      return { xs, serve }
    }
  }
  return Object.freeze(
    Object.assign(
      (routesArg?: unknown) => {
        const open = openingOf(routesArg)
        countPrimitiveCall(deps, 'crossSite')
        return deps.gate(async () => (await open()).xs)
      },
      crossSiteTransports({
        targetOrigin: deps.targetOrigin,
        text: (raw, what) => resolveCrossSiteText(raw, what, deps),
        targetUrl: (raw, what) => resolveTargetUrl(raw, what, deps),
        withPage: sharedOriginPages(deps, openingOf()),
        count: name => countPrimitiveCall(deps, name),
      }),
    ),
  )
}

/** A transport's url: on the target origin alone, the only one a cross-site page's proxy lets through. */
function resolveTargetUrl(raw: string, what: string, deps: KovoCrossSiteDeps): string {
  const { targetOrigin: base, uncoveredOrigins: uncovered, emitCounter } = deps
  const scope = { base, allowed: new Set([base]), uncovered, emitCounter }
  const href = scopedBrowserHref(raw, scope, USAGE)
  return withoutSecrets(deps.custody.resolveUrl(href, CROSS_SITE_PAGE), what, deps)
}

/**
 * The pages of the transports. All calls of a round that reach the same copy of the target share one virtual origin
 * (settlement refuses a control and a probe from two), each on its own path. The page and its route end with the call;
 * the origin ends with the round (`onOriginOpened`), as an origin the script opened itself does.
 */
function sharedOriginPages(
  deps: KovoCrossSiteDeps,
  openCrossSite: () => Promise<OpenedCrossSite>,
): CrossSiteTransportDeps['withPage'] {
  const origins = new Map<string, Promise<OpenedCrossSite>>()
  const routes = new Map<string, CrossSiteServedRoute>()
  let calls = 0
  const originOf = async (): Promise<OpenedCrossSite> => {
    const { port } = deps
    if (port.kind === 'unavailable') throw new Error(`cross_site_unavailable: ${port.reason}`)
    const copy = hopUniverseKeyOf(await port.dial())
    const known = origins.get(copy)
    if (known !== undefined) return known
    const opening = openCrossSite()
    origins.set(copy, opening)
    // The caller gets the failure; the next call opens afresh.
    opening.catch(() => origins.delete(copy))
    return opening
  }
  return (user, html, run) => {
    if (user === undefined)
      throw misuse(
        'the first argument is the user whose cookies the page carries (kovo.users.anon for none)',
      )
    resolvePagePersona(user, deps.hasPersona)
    return deps.gate(async () => {
      const { xs, serve } = await originOf()
      const path = `/${String((calls += 1))}`
      const headerEntries = [['content-type', 'text/html; charset=utf-8']] as const
      routes.set(path, { status: 200, headerEntries, body: html })
      serve(new Map(routes))
      try {
        const page = await xs.newPage(user)
        try {
          return await run({ page, url: xs.origin + path, origin: xs.origin })
        } finally {
          await page.close()
        }
      } finally {
        routes.delete(path)
        serve(new Map(routes))
      }
    })
  }
}
