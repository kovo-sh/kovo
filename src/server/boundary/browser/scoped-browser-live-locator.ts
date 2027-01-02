/**
 * Live Playwright object projections for `ScopedLivePage` (split from `scoped-browser-live-page.ts`): locators, frame
 * locators, responses, requests and script routes over ONE real page. Every input a script supplies (selector, value,
 * URL, file) passes the same host screens an isolated visit's actions do; every text that leaves the page is scrubbed.
 */
import type {
  PlaywrightFrameLocator as FrameLocator,
  PlaywrightLivePage as Page,
  PlaywrightLiveRoute as Route,
  PlaywrightLocator as Locator,
  PlaywrightRequest as Request,
  PlaywrightResponse as Response,
} from './launch.ts'
import type { BrowserInputFile, PlaywrightFilePayload } from './scoped-browser-types.ts'
import type { NamedSecret } from '../../redact.ts'
import { tappedBodyOf } from './wire-tap-resource-types.ts'
import { isSentBack, withoutMarkers } from './browser-credentials-mode.ts'
import type {
  CapturedLiveRequestCustody,
  LiveContinueOverrides,
  LiveLocatorOptions,
  LiveRequestMatcher,
  LiveTimeoutOptions,
  ScopedLiveLocator,
  ScopedLiveLocatorFactory,
  ScopedLiveRequest,
  ScopedLiveResponse,
  ScopedLiveRoute,
  ScopedLiveRouteHandler,
} from './scoped-browser-live-page-types.ts'
import type { LivePageIntervention } from './wire-tap-nav-ledger.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

/** Stable reason code of a refused script `route.fulfill` (no forged response ever reaches the page or fact log). */
export const ROUTE_FULFILL_FORBIDDEN = 'route_fulfill_forbidden'

export class RouteFulfillForbiddenError extends Error {
  static {
    brandAcrossModuleCopies(this, 'RouteFulfillForbiddenError')
  }

  readonly code = ROUTE_FULFILL_FORBIDDEN
  constructor() {
    super(
      `${ROUTE_FULFILL_FORBIDDEN}: live page routes may continue (through the host WireTap) or abort, never fulfill`,
    )
    this.name = 'RouteFulfillForbiddenError'
  }
}

/**
 * First failure raised where the script cannot catch it (a route handler or dialog listener Playwright invokes): held
 * and rethrown from the script's next awaited live call, never swallowed.
 */
export class LiveFailureLatch {
  private failure: { readonly error: unknown } | null = null

  record(error: unknown): void {
    this.failure ??= { error }
  }

  async run<T>(op: () => Promise<T>): Promise<T> {
    let result: T
    try {
      result = await op()
    } catch (error) {
      this.rethrow()
      throw error
    }
    this.rethrow()
    return result
  }

  private rethrow(): void {
    const held = this.failure
    if (held === null) return
    this.failure = null
    throw held.error
  }
}

/**
 * Whether a page's requests carry host replay custody: `custodied` (a WireTap lease: its persona custody secrets, read
 * at capture) or `uncustodied` (a Mode 2 cross-site page, whose requests never ride the broker: no replay exists).
 */
export type LiveRequestCustodyPort =
  | { readonly kind: 'custodied'; readonly secrets: () => readonly NamedSecret[] }
  | { readonly kind: 'uncustodied'; readonly reason: string }

/** Host screens + egress scrub one live page applies (built by `scoped-browser-live-page.ts`). */
export interface LivePageGuards {
  scrub(text: string): string
  /** Destructive-payload / length screen of a value the script types or submits (throws `BrokerDenied`). */
  screenValue(value: string, what: string): void
  screenSelector(selector: string): void
  /** An absolute, credential-free, in-grant http(s) URL resolved against the page's current URL (throws). */
  screenUrl(raw: string): URL
  screenFiles(files: readonly BrowserInputFile[]): PlaywrightFilePayload[]
  /**
   * Stamp raw user activation on the lease's ROOT document, BEFORE the input verb runs (a navigation its handler starts
   * already sees it), from any window of the lease (a popup can drive its opener). Every input verb stamps:
   * over-stamping only weakens a navigation claim.
   */
  activate(): void
  /** Count a script-produced response (route install / abort) in the lease's host-intervention ledger. */
  intervene(kind: LivePageIntervention): void
  readonly requestCustody: LiveRequestCustodyPort
  readonly latch: LiveFailureLatch
}

/** Pre-redaction custody of every custodied request view handed out (weak: dropped with the frozen view). */
const LIVE_REQUEST_CUSTODY = new WeakMap<ScopedLiveRequest, CapturedLiveRequestCustody>()

/** The host-only custody of a request view this module produced (`null`: a foreign object or an uncustodied page). */
export function capturedLiveRequestOf(req: ScopedLiveRequest): CapturedLiveRequestCustody | null {
  return LIVE_REQUEST_CUSTODY.get(req) ?? null
}

/** Scrubbed body bytes: a UTF-8 body is scrubbed as text, any other byte-for-byte through its latin1 view. */
function scrubBytes(g: LivePageGuards, bytes: Buffer): Uint8Array {
  const utf8 = bytes.toString('utf8')
  if (Buffer.from(utf8, 'utf8').equals(bytes)) return Buffer.from(g.scrub(utf8), 'utf8')
  return Buffer.from(g.scrub(bytes.toString('latin1')), 'latin1')
}

function scrubNullable(g: LivePageGuards, text: string | null): string | null {
  return text === null ? null : g.scrub(text)
}

function scrubHeaders(g: LivePageGuards, headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, g.scrub(v)]))
}

export function liveResponse(response: Response, g: LivePageGuards): ScopedLiveResponse {
  const text = async () => g.scrub(await response.text())
  return Object.freeze({
    status: response.status(),
    ok: response.ok(),
    url: g.scrub(response.url()),
    headers: () => scrubHeaders(g, response.headers()),
    text,
    json: async (): Promise<unknown> => JSON.parse(await text()),
    body: async () => scrubBytes(g, await response.body()),
    request: () => liveRequest(response.request(), g),
  })
}

function liveRequest(request: Request, g: LivePageGuards): ScopedLiveRequest {
  const view: ScopedLiveRequest = Object.freeze({
    url: () => g.scrub(request.url()),
    method: () => request.method(),
    headers: () => scrubHeaders(g, withoutMarkers(request.headers())),
    postData: () => scrubNullable(g, request.postData()),
    postDataBuffer: () => {
      const bytes = request.postDataBuffer()
      return bytes === null ? null : scrubBytes(g, bytes)
    },
    resourceType: () => request.resourceType(),
  })
  if (g.requestCustody.kind === 'custodied') {
    const method = request.method().toUpperCase()
    const rawHeaders = withoutMarkers(request.headers())
    LIVE_REQUEST_CUSTODY.set(
      view,
      Object.freeze({
        url: request.url(),
        method,
        resourceType: request.resourceType(),
        rawHeaders,
        wireBody: tappedBodyOf(method, rawHeaders, request),
        sourceSecrets: Object.freeze([...g.requestCustody.secrets()]),
      }),
    )
  }
  return view
}

/**
 * Playwright `page.waitForResponse` for the answers of apps: the host's own one, by which it has Chromium show a request
 * once more (`CredentialMarkers.sendBack`), stands for the answer to the request that follows it.
 */
export async function waitForAppResponse(
  page: Pick<Page, 'waitForResponse'>,
  matcher: Parameters<Page['waitForResponse']>[0],
  options: LiveTimeoutOptions | undefined,
): Promise<Response> {
  let response = await page.waitForResponse(matcher, options)
  while (isSentBack(response.request())) {
    const asked = response.request()
    const next = page.waitForResponse(r => r.request().redirectedFrom() === asked, options)
    // It may have been answered before anybody waited for it.
    const answered =
      asked
        .redirectedTo()
        ?.response()
        .then(r => r ?? next) ?? next
    response = await Promise.race([next, answered])
  }
  return response
}

/** Playwright `page.waitForRequest` over a live page: every request a matcher or the script sees is a scrubbed view. */
export async function liveWaitForRequest(
  page: Pick<Page, 'waitForRequest'>,
  matcher: LiveRequestMatcher,
  options: LiveTimeoutOptions | undefined,
  g: LivePageGuards,
): Promise<ScopedLiveRequest> {
  const native =
    typeof matcher === 'function' ? (r: Request) => matcher(liveRequest(r, g)) : matcher
  return liveRequest(await g.latch.run(() => page.waitForRequest(native, options)), g)
}

function screenOverrides(
  overrides: LiveContinueOverrides | undefined,
  g: LivePageGuards,
): Parameters<Route['fallback']>[0] {
  if (overrides === undefined) return undefined
  const { url, method, postData } = overrides
  const headers =
    overrides.headers === undefined
      ? undefined
      : Object.fromEntries(new Headers(overrides.headers).entries())
  if (method !== undefined) g.screenValue(method, 'route.continue method')
  if (postData !== undefined) g.screenValue(postData, 'route.continue postData')
  for (const value of Object.values(headers ?? {})) g.screenValue(value, 'route.continue header')
  return {
    ...(url !== undefined ? { url: g.screenUrl(url).href } : {}),
    ...(method !== undefined ? { method } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(postData !== undefined ? { postData } : {}),
  }
}

/**
 * Run one script route handler. `continue` is Playwright `fallback`: the request falls through to the context-level
 * host WireTap (scope classifier, broker persona custody, exchange recording), never straight to the network. A handler
 * that leaves the route unsettled falls through the same way; one that throws (e.g. `route_fulfill_forbidden`) aborts
 * the request fail-closed and its error is latched for the script's next live call.
 */
export async function runScriptRoute(
  route: Route,
  handler: ScopedLiveRouteHandler,
  g: LivePageGuards,
): Promise<void> {
  let settled = false
  const scoped: ScopedLiveRoute = Object.freeze({
    request: () => liveRequest(route.request(), g),
    continue: async (overrides?: LiveContinueOverrides) => {
      const screened = screenOverrides(overrides, g)
      settled = true
      await route.fallback(screened)
    },
    abort: async (errorCode?: string) => {
      settled = true
      g.intervene('script_route_aborted')
      await route.abort(errorCode)
    },
    fulfill: async (): Promise<never> => {
      throw new RouteFulfillForbiddenError()
    },
  })
  try {
    await handler(scoped)
  } catch (error) {
    g.latch.record(error)
    if (settled) return
    g.intervene('script_route_aborted')
    await route.abort('blockedbyclient').catch((e: unknown) => g.latch.record(e))
    return
  }
  if (!settled) await route.fallback()
}

/** How a locator `click()` reaches the page: Playwright's own click, or a host-dispatched witnessed click. */
export type LocatorClickDispatch = (
  loc: Locator,
  options: Parameters<ScopedLiveLocator['click']>[0],
) => Promise<void>

/** The Playwright locator behind each scoped one: a `has` / `hasNot` inner locator resolves here, or is refused. */
const NATIVE_LOCATOR = new WeakMap<ScopedLiveLocator, Locator>()

function nativeLocatorOf(inner: ScopedLiveLocator): Locator {
  const native = NATIVE_LOCATOR.get(inner)
  if (native === undefined) throw new TypeError('has / hasNot needs a locator of a live page')
  return native
}

function nativeOptions(o: LiveLocatorOptions | undefined): Parameters<Locator['filter']>[0] {
  if (o === undefined) return undefined
  const { has, hasNot, ...text } = o
  return {
    ...text,
    ...(has !== undefined ? { has: nativeLocatorOf(has) } : {}),
    ...(hasNot !== undefined ? { hasNot: nativeLocatorOf(hasNot) } : {}),
  }
}

/** The locator factories of a Playwright page. */
type PageLocators = Pick<
  Page,
  | 'locator'
  | 'getByRole'
  | 'getByText'
  | 'getByLabel'
  | 'getByPlaceholder'
  | 'getByTestId'
  | 'frameLocator'
>

function liveFactory(
  target: PageLocators | Locator | FrameLocator,
  g: LivePageGuards,
  click: LocatorClickDispatch,
): ScopedLiveLocatorFactory {
  const wrap = (loc: Locator) => liveLocator(loc, g, click)
  return {
    locator: (selector, options) => {
      g.screenSelector(selector)
      return wrap(target.locator(selector, nativeOptions(options)))
    },
    getByRole: (role, options) => wrap(target.getByRole(role, options)),
    getByText: (text, options) => wrap(target.getByText(text, options)),
    getByLabel: (text, options) => wrap(target.getByLabel(text, options)),
    getByPlaceholder: (text, options) => wrap(target.getByPlaceholder(text, options)),
    getByTestId: testId => wrap(target.getByTestId(testId)),
    frameLocator: selector => {
      g.screenSelector(selector)
      return Object.freeze(liveFactory(target.frameLocator(selector), g, click))
    },
  }
}

/** The page's own locator factories (`page.locator(...)`, `page.getByRole(...)`, `page.frameLocator(...)`). */
export function livePageLocators(
  page: PageLocators,
  g: LivePageGuards,
  click: LocatorClickDispatch,
): ScopedLiveLocatorFactory {
  return liveFactory(page, g, click)
}

function liveLocator(
  loc: Locator,
  g: LivePageGuards,
  click: LocatorClickDispatch,
): ScopedLiveLocator {
  const run = <T>(op: () => Promise<T>) => g.latch.run(op)
  const input = <T>(op: () => Promise<T>) => {
    g.activate()
    return run(op)
  }
  const scoped: ScopedLiveLocator = {
    ...liveFactory(loc, g, click),
    first: () => liveLocator(loc.first(), g, click),
    last: () => liveLocator(loc.last(), g, click),
    nth: (index: number) => liveLocator(loc.nth(index), g, click),
    filter: options => liveLocator(loc.filter(nativeOptions(options)), g, click),
    click: options => input(() => click(loc, options)),
    fill: (value, options) => {
      g.screenValue(value, 'fill')
      return input(() => loc.fill(value, options))
    },
    clear: options => input(() => loc.clear(options)),
    hover: options => input(() => loc.hover(options)),
    check: options => input(() => loc.check(options)),
    uncheck: options => input(() => loc.uncheck(options)),
    press: (key, options) => {
      g.screenValue(key, 'press')
      return input(() => loc.press(key, options))
    },
    pressSequentially: (text, options) => {
      g.screenValue(text, 'pressSequentially')
      return input(() => loc.pressSequentially(text, options))
    },
    selectOption: (values, options) => {
      const list = typeof values === 'string' ? [values] : [...values]
      for (const value of list) g.screenValue(value, 'selectOption')
      return input(() => loc.selectOption(list, options))
    },
    setInputFiles: (files, options) => {
      const payloads = g.screenFiles(files)
      return input(() => loc.setInputFiles(payloads, options))
    },
    textContent: async options => scrubNullable(g, await run(() => loc.textContent(options))),
    allTextContents: async () => (await run(() => loc.allTextContents())).map(t => g.scrub(t)),
    innerText: async options => g.scrub(await run(() => loc.innerText(options))),
    inputValue: async options => g.scrub(await run(() => loc.inputValue(options))),
    getAttribute: async (name, options) =>
      scrubNullable(g, await run(() => loc.getAttribute(name, options))),
    count: () => run(() => loc.count()),
    isVisible: options => run(() => loc.isVisible(options)),
    isHidden: options => run(() => loc.isHidden(options)),
    isEnabled: options => run(() => loc.isEnabled(options)),
    isChecked: options => run(() => loc.isChecked(options)),
    waitFor: options => run(() => loc.waitFor(options)),
  }
  NATIVE_LOCATOR.set(scoped, loc)
  return Object.freeze(scoped)
}
