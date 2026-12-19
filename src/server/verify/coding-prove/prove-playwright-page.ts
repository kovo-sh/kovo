/**
 * `user.newPage()` live Playwright pages (`layer: verify`): the script-facing `KovoPage` / `KovoLocator` over the ONE
 * real long-lived persona page `ScopedBrowserRuntime.openLivePage` opens (no step replay, no second browser path).
 *
 *   const page = await owner.newPage()            // bound to owner's host-custodied jar; closed on round exit
 *   await page.goto('/notes/' + kovo.mint('victimCanary'))
 *   await page.getByLabel('Title').fill(canary)   // round mint handles substitute only here, on the host
 *   const [res] = await Promise.all([page.waitForResponse(/\/api\/notes/), page.getByRole('button').click()])
 *
 * Every request the page makes still rides the host WireTap + broker (persona custody, origin allowlist, exchange
 * recording). Script text crossing INTO the page (`goto` / `route.continue` urls, `fill` / `selectOption` /
 * `setInputFiles` / `dialog.accept` values, selector and text arguments) resolves round mint handles to plaintext on
 * the host after a forged-handle check; a navigation url passes the same origin gate as `kovo.browser`
 * (`scopedBrowserHref`). Every string leaving the page (`textContent`, `content()`, `url()`, response bodies and
 * headers, intercepted requests, dialog text) is masked back to handles, so minted plaintext stays host-custodied.
 * Every async call parks behind the round call gate (never `kovo.sync`'s barrier: `Promise.all` stays the language
 * intrinsic); script callbacks (`route` handlers, `dialog` listeners, `waitForResponse` predicates) enter the realm
 * only through the round's watchdog-bounded `callScript`. `route.fulfill()` fails closed
 * (`route_fulfill_forbidden`): a script can never forge a response into the page.
 */
import { createHash } from 'node:crypto'
import { isRegExp } from 'node:util/types'
import type { ObservedDialog } from '../../boundary/browser/scoped-browser-attestor.ts'
import {
  ROUTE_FULFILL_FORBIDDEN,
  RouteFulfillForbiddenError,
} from '../../boundary/browser/scoped-browser-live-locator.ts'
import type {
  HostScopedLivePage,
  LiveLoadState,
  LiveNavCustody,
  LiveNavigationOptions,
  LiveResponseMatcher,
  LiveTimeoutOptions,
  LiveUrlMatcher,
  LiveWaitForState,
  ScopedLiveFrameLocator,
  ScopedLiveLocator,
  ScopedLiveLocatorFactory,
  ScopedLivePage,
  ScopedLiveRequest,
  ScopedLiveResponse,
  ScopedLiveRoute,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../../boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from '../../boundary/browser/wire-tap-request-guard.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  browserInputFilesOf,
  scopedBrowserHref,
  type BrowserUrlScope,
  type ProveBrowserCustody,
} from './prove-browser.ts'
import type { ProveBrowserBinding } from './prove-host-core.ts'
import type { ProveRoundQuiesceOf } from './prove-round-quiesce.ts'
import { assertNoForgedMintHandle, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const PAGE_USAGE =
  'const page = await user.newPage(); await page.goto(url); await page.getByRole(role, { name }).click(); ' +
  'page.locator(css).fill(value) / textContent() / ...; user.pages(); await user.waitForEvent("page")'
const ROUTE_USAGE =
  "await page.route('**/api/**', route => route.continue({ headers })) (glob string; continue or abort, never fulfill)"
const FILES_USAGE =
  "await locator.setInputFiles({ name, mimeType, content, encoding: 'utf8' | 'base64' }) (or an array of them)"
/** Playwright's own default action / wait timeout (`user.waitForEvent('page')` without `timeout`). */
const PLAYWRIGHT_DEFAULT_TIMEOUT_MS = 30_000

/** A Playwright-style response the live page received (host-masked: no minted plaintext leaves). */
interface KovoPageResponse {
  readonly status: () => number
  readonly ok: () => boolean
  readonly url: () => string
  readonly headers: () => Record<string, string>
  readonly text: () => Promise<string>
  readonly json: () => Promise<unknown>
}

/** Locator factories shared by pages, frame locators and locators (Playwright names and arguments). */
interface KovoLocatorFactory {
  readonly locator: (selector: unknown) => KovoLocator
  readonly getByRole: (role: unknown, options?: unknown) => KovoLocator
  readonly getByText: (text: unknown, options?: unknown) => KovoLocator
  readonly getByLabel: (text: unknown, options?: unknown) => KovoLocator
  readonly getByPlaceholder: (text: unknown, options?: unknown) => KovoLocator
  readonly getByTestId: (testId: unknown) => KovoLocator
  readonly frameLocator: (selector: unknown) => KovoLocatorFactory
}

interface KovoLocator extends KovoLocatorFactory {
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
  readonly waitForEvent: (event: unknown, options?: unknown) => Promise<KovoPage>
  readonly keyboard: { readonly press: (key: unknown) => Promise<void> }
  readonly on: (event: unknown, listener: unknown) => void
  readonly route: (pattern: unknown, handler: unknown) => Promise<void>
}

/**
 * The round's live pages per `kovo.users` persona: the required browser binding of `kovoUsersApi`. An unbound run
 * browser is a port whose `newPage` / `waitForPage` reject with `browser_unavailable` (never an optional member).
 */
export interface UserPagesPort {
  readonly newPage: (persona: string, options: unknown) => Promise<KovoPage>
  readonly pages: (persona: string) => readonly KovoPage[]
  readonly waitForPage: (persona: string, options: unknown) => Promise<KovoPage>
}

/** The round's owner view of {@link UserPagesPort}: `closeAll` runs once on round teardown (`state.deferred`). */
interface RoundUserPages extends UserPagesPort {
  readonly closeAll: () => Promise<void>
}

interface RoundUserPagesDeps {
  readonly binding: ProveBrowserBinding
  /** The round's ONE quiesce admission of every page subrequest (`roundBrowserQuiesceOf`). */
  readonly quiesceOf: ProveRoundQuiesceOf
  /** The round's `kovo.browser` custody: mint handle substitution of navigation urls and typed values. */
  readonly custody: Pick<ProveBrowserCustody, 'resolveUrl' | 'resolveText'>
  /** Round mint plaintexts -> handles (`scrubMintedSecretsFromBody`) on every string leaving the page. */
  readonly mask: (text: string) => string
  /** Host-minted nonces the passive dialog observer watches when a page opens (`browserExecNonce` plaintexts). */
  readonly dialogNonces: () => readonly string[]
  readonly origin: string
  readonly origins: readonly string[]
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  readonly callScript: (
    fn: (...a: unknown[]) => unknown,
    args: readonly unknown[],
  ) => Promise<unknown>
  /** Round cancellation: its abort tears every open page (and its Chromium lease) down. */
  readonly signal: AbortSignal
  readonly emitCounter: (name: string, delta?: number) => void
  /** Host-clock bracket of a root page's FIRST `goto`, binding its brokered entry (`roundLiveEntry`). */
  readonly liveEntry: <T>(
    persona: string,
    custody: LiveNavCustody,
    op: () => Promise<T>,
  ) => Promise<T>
}

const misuse = (problem: string, usage = PAGE_USAGE, code = 'sandbox_api_misuse'): never => {
  throw new ProveSandboxApiMisuseError(`live page: ${problem}`, usage, code)
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !isRegExp(v)

/** A Playwright option bag (`undefined` or a plain object) whose keys all belong to `allowed`. */
function optionsOf(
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

const timeoutOf = (raw: unknown, what: string): LiveTimeoutOptions =>
  optionsOf(raw, ['timeout'], what) as LiveTimeoutOptions

const LOAD_STATES: readonly string[] = ['load', 'domcontentloaded', 'networkidle']
const navigationOf = (raw: unknown, what: string): LiveNavigationOptions => {
  const o = optionsOf(raw, ['timeout', 'waitUntil'], what)
  if (o.waitUntil !== undefined && ![...LOAD_STATES, 'commit'].includes(String(o.waitUntil)))
    misuse(`${what}: waitUntil must be one of load, domcontentloaded, networkidle, commit`)
  return o as LiveNavigationOptions
}

const stringArg = (v: unknown, what: string): string =>
  typeof v === 'string' ? v : misuse(`${what} must be a string`)

/** Host-side text projections of one page: script text in (handles -> plaintext), page text out (masked). */
interface PageIo {
  readonly text: (v: unknown, what: string) => string
  readonly textOrRegExp: (v: unknown, what: string) => string | RegExp
  readonly url: (v: unknown, usage: string) => string
  readonly mask: (text: string) => string
  readonly maskOrNull: (text: string | null) => string | null
  readonly headers: (h: Record<string, string>) => Record<string, string>
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  readonly callScript: RoundUserPagesDeps['callScript']
  readonly liveEntry: RoundUserPagesDeps['liveEntry']
}

function pageIoOf(deps: RoundUserPagesDeps): PageIo {
  const scope: BrowserUrlScope = {
    base: deps.origin,
    allowed: new Set([deps.origin, ...deps.origins]),
    emitCounter: deps.emitCounter,
  }
  const text = (v: unknown, what: string): string => {
    const s = stringArg(v, what)
    assertNoForgedMintHandle(s, what)
    return deps.custody.resolveText(s)
  }
  return {
    text,
    textOrRegExp: (v, what) => (isRegExp(v) ? v : text(v, what)),
    url: (v, usage) => deps.custody.resolveUrl(scopedBrowserHref(v, scope, usage)),
    mask: deps.mask,
    maskOrNull: t => (t === null ? null : deps.mask(t)),
    headers: h => Object.fromEntries(Object.entries(h).map(([k, v]) => [k, deps.mask(v)])),
    gate: deps.gate,
    callScript: deps.callScript,
    liveEntry: deps.liveEntry,
  }
}

/** Where an action lands: its root lease's host nav custody and the target's canonical locator chain. */
interface ActionSite {
  readonly custody: LiveNavCustody
  readonly path: string
}

/** JSON with RegExp arguments kept as their source text (`JSON.stringify` would erase them to `{}`). */
const canonical = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) => (isRegExp(x) ? String(x) : x))

const childSite = (site: ActionSite, step: string, args: readonly unknown[]): ActionSite => ({
  custody: site.custody,
  path: `${site.path} >> ${step}(${canonical(args).slice(1, -1)})`,
})

/**
 * Record one non-entry action on its lease's arm transcript: target chain, verb and the HOST-RESOLVED arguments (mint
 * handles already substituted), canonically serialized so two arms compare byte for byte. Every action verb, extra
 * request header (`route.continue`), route install / abort and dialog answer records; read-only calls never do.
 */
function recordArmActionTranscript(site: ActionSite, verb: string, args: readonly unknown[]): void {
  site.custody.recordAction(canonical([site.path, verb, args]))
}

/** A script callback's boxed result as its truthiness (read on the realm value itself: no script code runs). */
const truthy = (boxed: unknown): boolean => Boolean(unboxRealmValue(boxed))

function responseOf(r: ScopedLiveResponse, io: PageIo): KovoPageResponse {
  const text = async () => io.mask(await r.text())
  return Object.freeze({
    status: () => r.status,
    ok: () => r.ok,
    url: () => io.mask(r.url),
    headers: () => io.headers(r.headers()),
    text,
    json: async () => wireJsonValue(await text()),
  })
}

/**
 * `response.json()` through the reviewed lossless wire decoder: only an unambiguous, complete document reads; a
 * repeated key or a malformed / truncated body throws (fail closed; read `text()` to see the raw wire).
 */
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

function requestOf(r: ScopedLiveRequest, io: PageIo) {
  return Object.freeze({
    url: () => io.mask(r.url()),
    method: () => r.method(),
    headers: () => io.headers(r.headers()),
    postData: () => io.maskOrNull(r.postData()),
    resourceType: () => r.resourceType(),
  })
}

/** `route.continue` overrides with mint handles resolved (the host WireTap re-screens scope and destructive input). */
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
    // Delegates to the port, which always refuses; re-raised as the script misuse it is.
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

/**
 * A `waitForURL` matcher: a host RegExp copy or a handle-resolved glob string. Playwright tests a URL predicate
 * synchronously on the host, which a realm callback (entered only through the async, watchdog-bounded `callScript`)
 * can never be, so a predicate fails closed instead of matching on a pending promise.
 */
function urlMatcherOf(raw: unknown, io: PageIo): LiveUrlMatcher {
  if (typeof raw === 'function')
    return misuse(
      'waitForURL(matcher): pass a glob string or a RegExp (a predicate cannot run synchronously here)',
    )
  return io.textOrRegExp(raw, 'waitForURL url')
}

function responseMatcherOf(raw: unknown, io: PageIo): LiveResponseMatcher {
  if (typeof raw !== 'function') return io.textOrRegExp(raw, 'waitForResponse url')
  const fn = raw as (...a: unknown[]) => unknown
  return async r => truthy(await io.callScript(fn, [responseOf(r, io)]))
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
/** `getByRole` options with a string accessible `name` handle-resolved like every other text argument. */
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
    browserInputFilesOf(Array.isArray(f) ? f : [f], 'setInputFiles files', FILES_USAGE, s =>
      io.text(s, 'setInputFiles file'),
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
        act('click')
        return l.click(t(o, 'click'))
      }),
    fill: (v: unknown, o?: unknown) =>
      io.gate(async () => {
        const value = io.text(v, 'fill value')
        act('fill', value)
        return l.fill(value, t(o, 'fill'))
      }),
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
        // The resolved payload bytes as one digest (a file body may be large; equality is what the arms compare).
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

/** One open live page of a persona: `root` pages own their Chromium lease; popups die with their root's context. */
interface TrackedPage {
  readonly persona: string
  readonly live: ScopedLivePage
  readonly page: KovoPage
  readonly root: boolean
}

interface PageRegistry {
  /** `custody` is the ROOT lease's (a popup's actions land on the transcript of the lease that opened it). */
  readonly track: (
    persona: string,
    live: ScopedLivePage,
    root: boolean,
    custody: LiveNavCustody,
  ) => KovoPage
}

function pageOf(
  live: ScopedLivePage,
  persona: string,
  io: PageIo,
  registry: PageRegistry,
  root: { readonly root: boolean; readonly custody: LiveNavCustody },
): KovoPage {
  const site: ActionSite = { custody: root.custody, path: root.root ? 'page' : 'popup' }
  const act = (verb: string, ...args: unknown[]) => recordArmActionTranscript(site, verb, args)
  // The root page's first `goto` loads the lease's entry document; every later navigation is an action.
  let entered = !root.root
  return Object.freeze({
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
    waitForURL: (m: unknown, o?: unknown) =>
      io.gate(async () => live.waitForURL(urlMatcherOf(m, io), navigationOf(o, 'waitForURL'))),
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
    waitForEvent: (event: unknown, o?: unknown) =>
      io.gate(async () => {
        if (event !== 'popup')
          misuse(`page.waitForEvent supports 'popup' only (user.waitForEvent('page') for pages)`)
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
      // Awaited by the host's passive observer; a throw is latched for the script's next live call.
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
}

/** A waiter of `user.waitForEvent('page')`: settled by the persona's next tracked page, a timeout or round exit. */
interface PageWaiter {
  readonly persona: string
  readonly settle: (
    outcome:
      | { readonly ok: true; readonly page: KovoPage }
      | { readonly ok: false; readonly error: unknown },
  ) => void
}

function boundUserPages(
  port: ReturnType<Extract<ProveBrowserBinding, { kind: 'bound' }>['forRound']>,
  deps: RoundUserPagesDeps,
): RoundUserPages {
  const io = pageIoOf(deps)
  const open = new Set<TrackedPage>()
  const waiters = new Set<PageWaiter>()
  const registry: PageRegistry = {
    track: (persona, live, root, custody) => {
      const page = pageOf(live, persona, io, registry, { root, custody })
      const entry: TrackedPage = { persona, live, root, page }
      open.add(entry)
      deps.emitCounter(root ? 'coding_prove.live_page.opened' : 'coding_prove.live_page.popup')
      for (const w of [...waiters])
        if (w.persona === persona) w.settle({ ok: true, page: entry.page })
      return entry.page
    },
  }
  const openOf = (persona: string): TrackedPage[] => {
    for (const e of open) if (e.live.isClosed()) open.delete(e)
    return [...open].filter(e => e.persona === persona)
  }
  return Object.freeze({
    newPage: (persona: string, options: unknown) =>
      deps.gate(async () => {
        optionsOf(options, [], 'user.newPage')
        const live: HostScopedLivePage = await port.openLivePage(persona, {
          signal: deps.signal,
          // Replaced by the round's own admission (`forRound` -> `withBrowserQuiesce`).
          quiesceOf: HOP_LEASE_ONLY,
          // A script live page has no caller fence (only the render sweep guards its requests).
          requestGuard: UNGUARDED_REQUESTS,
          dialogNonces: deps.dialogNonces(),
          // A script page's entry is its first `goto`, brokered live.
          entry: { kind: 'navigate' },
        })
        return registry.track(persona, live, true, live.navCustody)
      }),
    pages: (persona: string) => Object.freeze(openOf(persona).map(e => e.page)),
    waitForPage: (persona: string, options: unknown) =>
      deps.gate(() => {
        const timeout =
          timeoutOf(options, "user.waitForEvent('page')").timeout ?? PLAYWRIGHT_DEFAULT_TIMEOUT_MS
        const done = Promise.withResolvers<KovoPage>()
        const timer = setTimeout(
          () =>
            waiter.settle({
              ok: false,
              error: pageError(
                `user.waitForEvent('page'): no page opened in ${timeout}ms`,
                'live_page_timeout',
              ),
            }),
          timeout,
        )
        const waiter: PageWaiter = {
          persona,
          settle: outcome => {
            if (!waiters.delete(waiter)) return
            clearTimeout(timer)
            if (outcome.ok) done.resolve(outcome.page)
            else done.reject(outcome.error)
          },
        }
        waiters.add(waiter)
        return done.promise
      }),
    closeAll: async () => {
      const ended = pageError(
        "the round ended before user.waitForEvent('page') saw a page",
        'live_page_round_ended',
      )
      for (const w of [...waiters]) w.settle({ ok: false, error: ended })
      const roots = [...open].filter(e => e.root)
      open.clear()
      const closed = await Promise.allSettled(roots.map(e => e.live.close()))
      const failed = closed.find(c => c.status === 'rejected')
      if (failed !== undefined) throw failed.reason
    },
  })
}

const pageError = (problem: string, code: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`live page: ${problem}`, PAGE_USAGE, code)

/** A run without a rendered browser: every page entry rejects with the typed `browser_unavailable` misuse. */
function unavailableUserPages(reason: string, deps: RoundUserPagesDeps): RoundUserPages {
  const unavailable = async (): Promise<never> => {
    deps.emitCounter('coding_prove.browser.unavailable')
    return misuse(
      `this run has no rendered browser bound (${reason}); use user.fetch instead`,
      PAGE_USAGE,
      'browser_unavailable',
    )
  }
  return Object.freeze({
    newPage: unavailable,
    pages: () => Object.freeze([]),
    waitForPage: unavailable,
    closeAll: async () => undefined,
  })
}

/** The round's live pages over its browser binding (bound: real `openLivePage` pages; unavailable: fail closed). */
export function roundUserPages(deps: RoundUserPagesDeps): RoundUserPages {
  const binding = deps.binding
  switch (binding.kind) {
    case 'bound':
      return boundUserPages(binding.forRound(deps.quiesceOf), deps)
    case 'unavailable':
      return unavailableUserPages(binding.reason, deps)
    default:
      return assertNever(binding, 'ProveBrowserBinding')
  }
}
