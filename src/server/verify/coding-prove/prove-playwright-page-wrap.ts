/**
 * Shared Playwright `KovoPage` / `KovoLocator` sandbox wrapper (`layer: verify`, extracted from
 * `prove-playwright-page.ts` so `user.newPage()` and `kovo.crossSite().newPage()` share ONE wrapper without dual paths).
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { NO_LIVE_LEASE } from '../../boundary/browser/scoped-browser-live-attest.ts'
import { createHash } from 'node:crypto'
import { isRegExp } from 'node:util/types'
import type { ObservedDialog } from '../../boundary/browser/scoped-browser-attestor.ts'
import {
  ROUTE_FULFILL_FORBIDDEN,
  RouteFulfillForbiddenError,
} from '../../boundary/browser/scoped-browser-live-locator.ts'
import type {
  LiveLoadState,
  LiveNavCustody,
  LiveClickOptions,
  LiveNavigationOptions,
  LiveRequestMatcher,
  LiveResponseMatcher,
  LiveTimeoutOptions,
  LiveWaitForState,
  ScopedLiveFrameLocator,
  ScopedLiveLocator,
  ScopedLiveLocatorFactory,
  ScopedLivePage,
  ScopedLiveRequest,
  ScopedLiveResponse,
  ScopedLiveRoute,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { liveResponseRoundExchange } from '../../boundary/browser/scoped-browser-live-page.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { browserInputFilesOf } from './prove-form-carriers.ts'
import { bindDiffPageResponse } from './prove-diff.ts'
import { PAGE_USAGE, stringArg, type FillTarget, type PageIo } from './prove-playwright-page-io.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { registerPageRequestHandle } from './prove-page-request-replay.ts'
import { waitForUrlPredicate } from './prove-playwright-page-wait-url.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const ROUTE_USAGE =
  "await page.route('**/api/**', route => route.continue({ headers })) (glob string; continue or abort, never fulfill)"
const FILES_USAGE =
  "await locator.setInputFiles({ name, mimeType, content, encoding: 'utf8' | 'base64' }) (or an array of them)"

/** A Playwright-style response the live page received (host-masked: no minted plaintext leaves). */
export interface KovoPageResponse {
  readonly status: () => number
  readonly ok: () => boolean
  readonly url: () => string
  readonly headers: () => Record<string, string>
  readonly text: () => Promise<string>
  readonly json: () => Promise<unknown>
  readonly request: () => KovoPageRequest
}

/** A Playwright-style request a live page issued (host-masked); `user.fetch(req)` replays its host custody. */
export interface KovoPageRequest {
  readonly url: () => string
  readonly method: () => string
  readonly headers: () => Record<string, string>
  readonly postData: () => string | null
  readonly postDataBuffer: () => Uint8Array | null
  readonly resourceType: () => string
}

/** Locator factories shared by pages, frame locators and locators (Playwright names and arguments). */
export interface KovoLocatorFactory {
  readonly locator: (selector: unknown) => KovoLocator
  readonly getByRole: (role: unknown, options?: unknown) => KovoLocator
  readonly getByText: (text: unknown, options?: unknown) => KovoLocator
  readonly getByLabel: (text: unknown, options?: unknown) => KovoLocator
  readonly getByPlaceholder: (text: unknown, options?: unknown) => KovoLocator
  readonly getByTestId: (testId: unknown) => KovoLocator
  readonly frameLocator: (selector: unknown) => KovoLocatorFactory
}

export interface KovoLocator extends KovoLocatorFactory {
  readonly first: () => KovoLocator
  readonly last: () => KovoLocator
  readonly nth: (index: unknown) => KovoLocator
  readonly click: (options?: unknown) => Promise<void>
  readonly fill: (value: unknown, options?: unknown) => Promise<void>
  readonly hover: (options?: unknown) => Promise<void>
  readonly check: (options?: unknown) => Promise<void>
  readonly press: (key: unknown, options?: unknown) => Promise<void>
  readonly selectOption: (values: unknown, options?: unknown) => Promise<string[]>
  readonly setInputFiles: (files: unknown, options?: unknown) => Promise<void>
  readonly textContent: (options?: unknown) => Promise<string | null>
  readonly innerText: (options?: unknown) => Promise<string>
  readonly inputValue: (options?: unknown) => Promise<string>
  readonly getAttribute: (name: unknown, options?: unknown) => Promise<string | null>
  readonly count: () => Promise<number>
  readonly isVisible: () => Promise<boolean>
  readonly waitFor: (options?: unknown) => Promise<void>
}

export interface KovoPage extends KovoLocatorFactory {
  readonly goto: (url: unknown, options?: unknown) => Promise<KovoPageResponse | null>
  readonly reload: (options?: unknown) => Promise<KovoPageResponse | null>
  readonly close: () => Promise<void>
  readonly isClosed: () => boolean
  readonly url: () => string
  readonly content: () => Promise<string>
  readonly waitForURL: (matcher: unknown, options?: unknown) => Promise<void>
  readonly waitForLoadState: (state?: unknown, options?: unknown) => Promise<void>
  readonly waitForResponse: (matcher: unknown, options?: unknown) => Promise<KovoPageResponse>
  readonly waitForRequest: (matcher: unknown, options?: unknown) => Promise<KovoPageRequest>
  readonly waitForEvent: (event: unknown, options?: unknown) => Promise<KovoPage>
  readonly keyboard: { readonly press: (key: unknown) => Promise<void> }
  readonly on: (event: unknown, listener: unknown) => void
  readonly route: (pattern: unknown, handler: unknown) => Promise<void>
}

export interface PageRegistry {
  /** `custody` is the ROOT lease's (a popup's actions land on the transcript of the lease that opened it). */
  readonly track: (
    persona: string,
    live: ScopedLivePage,
    root: boolean,
    custody: LiveNavCustody,
  ) => KovoPage
}

/**
 * Action-transcript `LiveNavCustody` of one Mode 2 cross-site page: its navigation and wire facts are witnessed via CDP
 * (never Mode 1 WireTap nav custody), but every non-entry script action (`ActionSite` path + verb + args) is recorded
 * host-side so the `browser_clickjacking` kernel can bind the unauthenticated twin's click to the owner's.
 */
export function crossSiteActionCustody(): LiveNavCustody {
  const actions: string[] = []
  return Object.freeze({
    jarRef: 'cross_site',
    entryExchangeRef: () => null,
    brokeredEntry: () => null,
    leaseExchangeRefs: () => [],
    rootNavAttempts: () => [],
    submitResponses: () => [],
    actions: () => [...actions],
    recordAction: (action: string) => void actions.push(action),
    execWitness: () => NO_LIVE_LEASE,
  })
}

export const misuse = (
  problem: string,
  usage = PAGE_USAGE,
  code: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): never => {
  throw new ProveSandboxApiMisuseError(`live page: ${problem}`, usage, code)
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !isRegExp(v)

/** A Playwright option bag (`undefined` or a plain object) whose keys all belong to `allowed`. */
export function optionsOf(
  raw: unknown,
  allowed: readonly string[],
  what: string,
): Record<string, unknown> {
  if (raw === undefined) return {}
  if (!isRecord(raw)) return misuse(`${what} options must be an object`)
  for (const key of Object.keys(raw))
    if (!allowed.includes(key))
      misuse(`${what}: unknown option "${key}" (allowed: ${allowed.join(', ')})`)
  const t = raw.timeout
  if (t !== undefined && (typeof t !== 'number' || !Number.isFinite(t) || t < 0))
    misuse(`${what}: timeout must be a finite number >= 0 (ms)`)
  return raw
}

export const timeoutOf = (raw: unknown, what: string): LiveTimeoutOptions =>
  optionsOf(raw, ['timeout'], what) as LiveTimeoutOptions

const LOAD_STATES: readonly string[] = ['load', 'domcontentloaded', 'networkidle']
const navigationOf = (raw: unknown, what: string): LiveNavigationOptions => {
  const o = optionsOf(raw, ['timeout', 'waitUntil'], what)
  if (o.waitUntil !== undefined && ![...LOAD_STATES, 'commit'].includes(String(o.waitUntil)))
    misuse(`${what}: waitUntil must be one of load, domcontentloaded, networkidle, commit`)
  return o as LiveNavigationOptions
}

interface ActionSite {
  readonly custody: LiveNavCustody
  readonly path: string
  readonly document: FillTarget
}

const canonical = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) => (isRegExp(x) ? String(x) : x))

/**
 * Playwright crosses into a child frame only through its `internal:control=enter-frame` selector part (what
 * `frameLocator` itself emits); its parser compares that part's body verbatim, so a raw `locator()` selector that never
 * contains the body cannot leave the page's own document. Matching the bare body over-refuses quoted or malformed
 * variants, which only fails a secret fill closed.
 */
const PLAYWRIGHT_ENTER_FRAME_BODY = 'enter-frame'
const entersFrame = (step: string, args: readonly unknown[]): boolean =>
  step === 'frameLocator' ||
  (step === 'locator' &&
    args.some(a => typeof a === 'string' && a.includes(PLAYWRIGHT_ENTER_FRAME_BODY)))

const childSite = (site: ActionSite, step: string, args: readonly unknown[]): ActionSite => ({
  custody: site.custody,
  path: `${site.path} >> ${step}(${canonical(args).slice(1, -1)})`,
  document: { url: site.document.url, framed: site.document.framed || entersFrame(step, args) },
})

function recordArmActionTranscript(site: ActionSite, verb: string, args: readonly unknown[]): void {
  site.custody.recordAction(canonical([site.path, verb, args]))
}

const truthy = (boxed: unknown): boolean => Boolean(unboxRealmValue(boxed))

function responseOf(r: ScopedLiveResponse, io: PageIo): KovoPageResponse {
  const text = async () => io.mask(await r.text())
  const response: KovoPageResponse = Object.freeze({
    status: () => r.status,
    ok: () => r.ok,
    url: () => io.mask(r.url),
    headers: () => io.headers(r.headers()),
    text,
    json: async () => wireJsonValue(await text()),
    request: () => requestOf(r.request(), io),
  })
  bindDiffPageResponse(response, liveResponseRoundExchange(r))
  return response
}

function wireJsonValue(body: string): unknown {
  const wj = parseWireJsonText(body)
  switch (wj.kind) {
    case 'unique':
      return wj.value
    case 'duplicate_key':
      throw new SyntaxError(
        `response.json(): repeated JSON key at ${wj.duplicatePaths.join(', ')}; read text()`,
      )
    case 'invalid_or_truncated':
      throw new SyntaxError(`response.json(): body is not a complete JSON document (${wj.reason})`)
    default:
      return assertNever(wj)
  }
}

const maybeResponseOf = (r: ScopedLiveResponse | null, io: PageIo): KovoPageResponse | null =>
  r === null ? null : responseOf(r, io)

/** Body bytes masked like `postData`: a UTF-8 body as text, any other byte for byte through its latin1 view. */
function maskBytes(bytes: Uint8Array | null, io: PageIo): Uint8Array | null {
  if (bytes === null) return null
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const utf8 = buf.toString('utf8')
  if (Buffer.from(utf8, 'utf8').equals(buf)) return Buffer.from(io.mask(utf8), 'utf8')
  return Buffer.from(io.mask(buf.toString('latin1')), 'latin1')
}

/** The frozen script view of `r`, registered for `user.fetch(req)` replay under the page's round. */
function requestOf(r: ScopedLiveRequest, io: PageIo): KovoPageRequest {
  const view: KovoPageRequest = Object.freeze({
    url: () => io.mask(r.url()),
    method: () => r.method(),
    headers: () => io.headers(r.headers()),
    postData: () => io.maskOrNull(r.postData()),
    postDataBuffer: () => maskBytes(r.postDataBuffer(), io),
    resourceType: () => r.resourceType(),
  })
  registerPageRequestHandle(view, r, io.roundId)
  return view
}

function continueOverridesOf(raw: unknown, io: PageIo) {
  const o = optionsOf(raw, ['url', 'method', 'headers', 'postData'], 'route.continue')
  const headers =
    o.headers === undefined
      ? undefined
      : Object.fromEntries(
          [...new Headers(o.headers as ConstructorParameters<typeof Headers>[0])].map(([k, v]) => [
            k,
            io.text(v, `route.continue header ${k}`),
          ]),
        )
  return {
    ...(o.url !== undefined ? { url: io.url(o.url, ROUTE_USAGE) } : {}),
    ...(o.method !== undefined ? { method: stringArg(o.method, 'route.continue method') } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(o.postData !== undefined
      ? { postData: io.text(o.postData, 'route.continue postData') }
      : {}),
  }
}

function routeOf(route: ScopedLiveRoute, io: PageIo, site: ActionSite) {
  const request = requestOf(route.request(), io)
  const target = [route.request().method(), route.request().url()]
  return Object.freeze({
    request: () => request,
    continue: async (overrides?: unknown) => {
      const resolved = continueOverridesOf(overrides, io)
      recordArmActionTranscript(site, 'route.continue', [...target, resolved])
      return route.continue(resolved)
    },
    abort: async (errorCode?: unknown) => {
      const code =
        errorCode === undefined ? undefined : stringArg(errorCode, 'route.abort errorCode')
      recordArmActionTranscript(site, 'route.abort', [...target, code ?? null])
      return route.abort(code)
    },
    fulfill: async (): Promise<never> => {
      try {
        return await route.fulfill()
      } catch (err) {
        if (!(err instanceof RouteFulfillForbiddenError)) throw err
        return misuse(err.message, ROUTE_USAGE, ROUTE_FULFILL_FORBIDDEN)
      }
    },
  })
}

function dialogOf(d: ObservedDialog, io: PageIo, site: ActionSite) {
  return Object.freeze({
    type: () => d.type(),
    message: () => io.mask(d.message()),
    defaultValue: () => io.mask(d.defaultValue()),
    accept: async (promptText?: unknown) => {
      const text =
        promptText === undefined ? undefined : io.text(promptText, 'dialog.accept promptText')
      recordArmActionTranscript(site, 'dialog.accept', [d.type(), text ?? null])
      return d.accept(text)
    },
    dismiss: () => {
      recordArmActionTranscript(site, 'dialog.dismiss', [d.type()])
      return d.dismiss()
    },
  })
}

function waitForUrlOf(live: ScopedLivePage, raw: unknown, o: unknown, io: PageIo): Promise<void> {
  const options = navigationOf(o, 'waitForURL')
  if (typeof raw !== 'function') {
    const m = io.urlMatcher(raw, 'waitForURL url')
    return live.waitForURL(typeof m === 'string' ? m : url => m(url.href), options)
  }
  const fn = raw as (...a: unknown[]) => unknown
  const test = async (url: URL) => truthy(await io.callScript(fn, [url]))
  return waitForUrlPredicate({ live, test, mask: io.mask, options })
}

function responseMatcherOf(raw: unknown, io: PageIo): LiveResponseMatcher {
  if (typeof raw !== 'function') {
    const m = io.urlMatcher(raw, 'waitForResponse url')
    return typeof m === 'string' ? m : r => m(r.url)
  }
  const fn = raw as (...a: unknown[]) => unknown
  return async r => truthy(await io.callScript(fn, [responseOf(r, io)]))
}

function requestMatcherOf(raw: unknown, io: PageIo): LiveRequestMatcher {
  if (typeof raw !== 'function') {
    const m = io.urlMatcher(raw, 'waitForRequest url')
    return typeof m === 'string' ? m : r => m(r.url())
  }
  const fn = raw as (...a: unknown[]) => unknown
  return async r => truthy(await io.callScript(fn, [requestOf(r, io)]))
}

function factoryOf(
  target: ScopedLiveLocatorFactory,
  io: PageIo,
  site: ActionSite,
): KovoLocatorFactory {
  const sel = (v: unknown) => io.text(v, 'selector')
  const text = (v: unknown, what: string) => io.textOrRegExp(v, what)
  const at = (step: string, ...args: unknown[]) => childSite(site, step, args)
  return {
    locator: s => {
      const css = sel(s)
      return locatorOf(target.locator(css), io, at('locator', css))
    },
    getByRole: (role, options) => {
      const r = stringArg(role, 'role') as Parameters<ScopedLiveLocatorFactory['getByRole']>[0]
      const o = options === undefined ? undefined : roleOptions(options, io)
      return locatorOf(target.getByRole(r, o as never), io, at('getByRole', r, o ?? null))
    },
    getByText: (t, o) => {
      const [v, opts] = [text(t, 'text'), textOptions(o)]
      return locatorOf(target.getByText(v, opts), io, at('getByText', v, opts ?? null))
    },
    getByLabel: (t, o) => {
      const [v, opts] = [text(t, 'label'), textOptions(o)]
      return locatorOf(target.getByLabel(v, opts), io, at('getByLabel', v, opts ?? null))
    },
    getByPlaceholder: (t, o) => {
      const [v, opts] = [text(t, 'placeholder'), textOptions(o)]
      return locatorOf(
        target.getByPlaceholder(v, opts),
        io,
        at('getByPlaceholder', v, opts ?? null),
      )
    },
    getByTestId: id => {
      const v = text(id, 'testId')
      return locatorOf(target.getByTestId(v), io, at('getByTestId', v))
    },
    frameLocator: s => {
      const css = sel(s)
      return frameOf(target.frameLocator(css), io, at('frameLocator', css))
    },
  }
}

const ROLE_OPTION_KEYS = [
  'name',
  'exact',
  'checked',
  'disabled',
  'expanded',
  'includeHidden',
  'level',
  'pressed',
  'selected',
]
const roleOptions = (raw: unknown, io: PageIo): Record<string, unknown> => {
  const o = optionsOf(raw, ROLE_OPTION_KEYS, 'getByRole')
  return o.name === undefined ? o : { ...o, name: io.textOrRegExp(o.name, 'getByRole name') }
}
const textOptions = (raw: unknown) =>
  raw === undefined ? undefined : (optionsOf(raw, ['exact'], 'text locator') as { exact?: boolean })

const frameOf = (f: ScopedLiveFrameLocator, io: PageIo, site: ActionSite): KovoLocatorFactory =>
  Object.freeze(factoryOf(f, io, site))

function locatorOf(l: ScopedLiveLocator, io: PageIo, site: ActionSite): KovoLocator {
  const t = (o: unknown, what: string) => timeoutOf(o, `locator.${what}`)
  const values = (v: unknown): string[] =>
    (Array.isArray(v) ? v : [v]).map(x => io.text(x, 'selectOption value'))
  const files = (f: unknown) =>
    browserInputFilesOf(
      Array.isArray(f) ? f : [f],
      'setInputFiles files',
      problem => {
        throw new ProveSandboxApiMisuseError(problem, FILES_USAGE)
      },
      s => io.text(s, 'setInputFiles file'),
    )
  const act = (verb: string, ...args: unknown[]) => recordArmActionTranscript(site, verb, args)
  return Object.freeze({
    ...factoryOf(l, io, site),
    first: () => locatorOf(l.first(), io, childSite(site, 'first', [])),
    last: () => locatorOf(l.last(), io, childSite(site, 'last', [])),
    nth: (i: unknown) => {
      const n = Number.isInteger(i) ? (i as number) : misuse('nth(index) needs an integer')
      return locatorOf(l.nth(n), io, childSite(site, 'nth', [n]))
    },
    click: (o?: unknown) =>
      io.gate(async () => {
        const options = optionsOf(o, ['timeout', 'noWaitAfter'], 'locator.click')
        if (options.noWaitAfter !== undefined && typeof options.noWaitAfter !== 'boolean')
          misuse('locator.click: noWaitAfter must be a boolean')
        act('click')
        return l.click(options as LiveClickOptions)
      }),
    fill: (v: unknown, o?: unknown) =>
      io.gate(() =>
        io.fill(v, site.document, (value, transcript) => {
          act('fill', transcript)
          return l.fill(value, t(o, 'fill'))
        }),
      ),
    hover: (o?: unknown) =>
      io.gate(async () => {
        act('hover')
        return l.hover(t(o, 'hover'))
      }),
    check: (o?: unknown) =>
      io.gate(async () => {
        act('check')
        return l.check(t(o, 'check'))
      }),
    press: (k: unknown, o?: unknown) =>
      io.gate(async () => {
        const key = stringArg(k, 'press key')
        act('press', key)
        return l.press(key, t(o, 'press'))
      }),
    selectOption: (v: unknown, o?: unknown) =>
      io.gate(async () => {
        const chosen = values(v)
        act('selectOption', chosen)
        return (await l.selectOption(chosen, t(o, 'selectOption'))).map(io.mask)
      }),
    setInputFiles: (f: unknown, o?: unknown) =>
      io.gate(async () => {
        const payload = files(f)
        act('setInputFiles', createHash('sha256').update(canonical(payload)).digest('hex'))
        return l.setInputFiles(payload, t(o, 'setInputFiles'))
      }),
    textContent: (o?: unknown) =>
      io.gate(async () => io.maskOrNull(await l.textContent(t(o, 'textContent')))),
    innerText: (o?: unknown) => io.gate(async () => io.mask(await l.innerText(t(o, 'innerText')))),
    inputValue: (o?: unknown) =>
      io.gate(async () => io.mask(await l.inputValue(t(o, 'inputValue')))),
    getAttribute: (name: unknown, o?: unknown) =>
      io.gate(async () =>
        io.maskOrNull(
          await l.getAttribute(stringArg(name, 'attribute name'), t(o, 'getAttribute')),
        ),
      ),
    count: () => io.gate(() => l.count()),
    isVisible: () => io.gate(() => l.isVisible()),
    waitFor: (o?: unknown) =>
      io.gate(async () => {
        const opts = optionsOf(o, ['timeout', 'state'], 'locator.waitFor')
        return l.waitFor(opts as LiveTimeoutOptions & { readonly state?: LiveWaitForState })
      }),
  })
}

/** Wrap one `ScopedLivePage` into the script-facing frozen `KovoPage`. */
export function pageOf(
  live: ScopedLivePage,
  persona: string,
  io: PageIo,
  registry: PageRegistry,
  root: { readonly root: boolean; readonly custody: LiveNavCustody },
): KovoPage {
  const site: ActionSite = {
    custody: root.custody,
    path: root.root ? 'page' : 'popup',
    document: { url: () => live.url(), framed: false },
  }
  const act = (verb: string, ...args: unknown[]) => recordArmActionTranscript(site, verb, args)
  let entered = !root.root
  const page: KovoPage = Object.freeze({
    ...factoryOf(live, io, site),
    goto: (url: unknown, o?: unknown) =>
      io.gate(async () => {
        const href = io.url(url, PAGE_USAGE)
        const go = () => live.goto(href, navigationOf(o, 'goto'))
        const first = !entered
        if (entered) act('goto', href)
        entered = true
        return maybeResponseOf(await (first ? io.liveEntry(persona, root.custody, go) : go()), io)
      }),
    reload: (o?: unknown) =>
      io.gate(async () => {
        act('reload')
        return maybeResponseOf(await live.reload(navigationOf(o, 'reload')), io)
      }),
    close: () => io.gate(() => live.close()),
    isClosed: () => live.isClosed(),
    url: () => io.mask(live.url()),
    content: () => io.gate(async () => io.mask(await live.content())),
    waitForURL: (m: unknown, o?: unknown) => io.gate(() => waitForUrlOf(live, m, o, io)),
    waitForLoadState: (state?: unknown, o?: unknown) =>
      io.gate(async () => {
        if (state !== undefined && !LOAD_STATES.includes(String(state)))
          misuse('waitForLoadState(state): one of load, domcontentloaded, networkidle')
        return live.waitForLoadState(
          state as LiveLoadState | undefined,
          timeoutOf(o, 'waitForLoadState'),
        )
      }),
    waitForResponse: (m: unknown, o?: unknown) =>
      io.gate(async () =>
        responseOf(
          await live.waitForResponse(responseMatcherOf(m, io), timeoutOf(o, 'waitForResponse')),
          io,
        ),
      ),
    waitForRequest: (m: unknown, o?: unknown) =>
      io.gate(async () =>
        requestOf(
          await live.waitForRequest(requestMatcherOf(m, io), timeoutOf(o, 'waitForRequest')),
          io,
        ),
      ),
    waitForEvent: (event: unknown, o?: unknown) =>
      io.gate(async () => {
        if (event === 'close') {
          await live.waitForEvent('close', timeoutOf(o, 'waitForEvent'))
          return page
        }
        if (event !== 'popup')
          misuse(
            `page.waitForEvent supports 'popup' and 'close' only (user.waitForEvent('page') for pages)`,
          )
        return registry.track(
          persona,
          await live.waitForEvent('popup', timeoutOf(o, 'waitForEvent')),
          false,
          root.custody,
        )
      }),
    keyboard: Object.freeze({
      press: (key: unknown) =>
        io.gate(async () => {
          const k = stringArg(key, 'keyboard.press key')
          act('keyboard.press', k)
          return live.keyboardPress(k)
        }),
    }),
    on: (event: unknown, listener: unknown): void => {
      if (event !== 'dialog') misuse(`page.on supports 'dialog' only`)
      if (typeof listener !== 'function') misuse('page.on("dialog", listener) needs a function')
      const fn = listener as (...a: unknown[]) => unknown
      live.on('dialog', async d => {
        await io.callScript(fn, [dialogOf(d, io, site)])
      })
    },
    route: (pattern: unknown, handler: unknown) =>
      io.gate(async () => {
        if (typeof pattern !== 'string')
          misuse('route(pattern): pattern must be a glob string', ROUTE_USAGE)
        if (typeof handler !== 'function')
          misuse('route(pattern, handler) needs a function', ROUTE_USAGE)
        const fn = handler as (...a: unknown[]) => unknown
        const glob = io.text(pattern, 'route pattern')
        act('route', glob)
        await live.route(glob, async r => {
          await io.callScript(fn, [routeOf(r, io, site)])
        })
      }),
  })
  return page
}
