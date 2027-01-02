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
 * recording). Script text crossing INTO the page resolves round mint handles to plaintext on the host; every string
 * leaving the page is masked back to handles (`prove-playwright-page-io.ts`).
 *
 * The wrapper ({@link pageOf}) is shared with `kovo.crossSite().newPage()`. The method table `KOVO_PAGE_POLICY`
 * (`prove-page-policy.ts`) drives it: an allowed method decodes its arguments (`DECODE`), records its action, calls the
 * live page and projects the result; a denied one refuses with its runnable replacement; anything else does not exist.
 * Only methods with their own choreography (entry `goto`, secret `fill`, selector shorthands, event listeners,
 * predicates) are written out.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { NO_LIVE_LEASE } from '../../boundary/browser/scoped-browser-live-attest.ts'
import type {
  HostScopedLivePage,
  LiveNavCustody,
  LivePageEmulation,
  ScopedLiveLocator,
  ScopedLiveLocatorFactory,
  ScopedLivePage,
  ScopedLiveRequest,
  ScopedLiveResponse,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import type { LivePageCapture } from '../../boundary/browser/scoped-browser-grant.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ProveBrowserCustody } from './prove-browser.ts'
import type { RenderedDomReader } from './prove-rendered-dom.ts'
import type { RoundBrowser, RoundBrowserPort } from './prove-round-browser.ts'
import type { LivePageWriteSeal } from './prove-live-page-write-seal.ts'
import {
  KOVO_PAGE_POLICY,
  type KovoFactoryMethod,
  type KovoKeyboardMethod,
  type KovoLocatorMethod,
  type KovoPageMethod,
  type PageMethodPolicy,
  type PageOutKind,
} from './prove-page-policy.ts'
import {
  DECODE,
  LOCATOR_HANDLES,
  waitForUrlOf,
  type DecodedArg,
} from './prove-playwright-page-args.ts'
import {
  childSite,
  misuse,
  navigationOf,
  optionsOf,
  recordArmActionTranscript,
  timeoutOf,
  type ActionSite,
} from './prove-playwright-page-call.ts'
import {
  openPageIoRound,
  PAGE_USAGE,
  pageIoOf,
  stringArg,
  type PageIo,
  type PageIoDeps,
} from './prove-playwright-page-io.ts'
import {
  consoleMessageOf,
  deniedMembers,
  dialogOf,
  maybeResponseOf,
  pageErrorOf,
  requestOf,
  ROUTE_USAGE,
  routeOf,
  type Members,
} from './prove-playwright-page-views.ts'
import { ProveSandboxApiMisuseError, type ProveHttpRequest } from './prove-sandbox-api.ts'
import type { NonceRecipient } from './prove-handle-subst.ts'
import {
  resolvePageRequestReplay,
  type PageRequestReplayContext,
} from './prove-page-request-replay.ts'
import { PLAYWRIGHT_DEFAULT_TIMEOUT_MS } from './prove-playwright-page-wait-url.ts'

/** A Playwright-style response the live page received (host-masked: no minted plaintext leaves). */
export interface KovoPageResponse {
  readonly status: () => number
  readonly ok: () => boolean
  readonly url: () => string
  readonly headers: () => Record<string, string>
  readonly text: () => Promise<string>
  readonly json: () => Promise<unknown>
  readonly body: () => Promise<Uint8Array>
  readonly request: () => KovoPageRequest
}

/** A Playwright-style request a live page issued (host-masked); `user.fetch(req)` replays its host custody. */
export interface KovoPageRequest {
  readonly url: () => string
  readonly method: () => string
  readonly headers: () => Record<string, string>
  readonly postData: () => string | null
  readonly postDataJSON: () => unknown
  readonly postDataBuffer: () => Uint8Array | null
  readonly resourceType: () => string
}

/** Locator factories shared by pages, frame locators and locators (Playwright names and arguments). */
export interface KovoLocatorFactory {
  readonly locator: (selector: unknown, options?: unknown) => KovoLocator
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
  readonly filter: (options?: unknown) => KovoLocator
  readonly all: () => Promise<KovoLocator[]>
  readonly click: (options?: unknown) => Promise<void>
  readonly fill: (value: unknown, options?: unknown) => Promise<void>
  readonly clear: (options?: unknown) => Promise<void>
  readonly hover: (options?: unknown) => Promise<void>
  readonly check: (options?: unknown) => Promise<void>
  readonly uncheck: (options?: unknown) => Promise<void>
  readonly press: (key: unknown, options?: unknown) => Promise<void>
  readonly pressSequentially: (text: unknown, options?: unknown) => Promise<void>
  readonly selectOption: (values: unknown, options?: unknown) => Promise<string[]>
  readonly setInputFiles: (files: unknown, options?: unknown) => Promise<void>
  readonly textContent: (options?: unknown) => Promise<string | null>
  readonly allTextContents: () => Promise<string[]>
  readonly innerText: (options?: unknown) => Promise<string>
  readonly inputValue: (options?: unknown) => Promise<string>
  readonly getAttribute: (name: unknown, options?: unknown) => Promise<string | null>
  readonly count: () => Promise<number>
  readonly isVisible: (options?: unknown) => Promise<boolean>
  readonly isHidden: (options?: unknown) => Promise<boolean>
  readonly isEnabled: (options?: unknown) => Promise<boolean>
  readonly isChecked: (options?: unknown) => Promise<boolean>
  readonly waitFor: (options?: unknown) => Promise<void>
}

export interface KovoPage extends KovoLocatorFactory {
  readonly goto: (url: unknown, options?: unknown) => Promise<KovoPageResponse | null>
  readonly reload: (options?: unknown) => Promise<KovoPageResponse | null>
  readonly goBack: (options?: unknown) => Promise<KovoPageResponse | null>
  readonly goForward: (options?: unknown) => Promise<KovoPageResponse | null>
  readonly close: () => Promise<void>
  readonly isClosed: () => boolean
  readonly url: () => string
  readonly title: () => Promise<string>
  readonly consoleMessages: () => Promise<unknown[]>
  readonly pageErrors: () => Promise<unknown[]>
  readonly content: () => Promise<string>
  readonly waitForURL: (matcher: unknown, options?: unknown) => Promise<void>
  readonly waitForLoadState: (state?: unknown, options?: unknown) => Promise<void>
  readonly waitForResponse: (matcher: unknown, options?: unknown) => Promise<KovoPageResponse>
  readonly waitForRequest: (matcher: unknown, options?: unknown) => Promise<KovoPageRequest>
  readonly waitForEvent: (event: unknown, options?: unknown) => Promise<KovoPage>
  readonly fill: (selector: unknown, value: unknown, options?: unknown) => Promise<void>
  readonly click: (selector: unknown, options?: unknown) => Promise<void>
  readonly textContent: (selector: unknown, options?: unknown) => Promise<string | null>
  readonly innerText: (selector: unknown, options?: unknown) => Promise<string>
  readonly getAttribute: (
    selector: unknown,
    name: unknown,
    options?: unknown,
  ) => Promise<string | null>
  readonly waitForSelector: (selector: unknown, options?: unknown) => Promise<KovoLocator>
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

/** Text of any shape with every string masked (`null` stays `null`). */
function maskedText(value: unknown, io: PageIo): unknown {
  return Array.isArray(value)
    ? value.map(v => maskedText(v, io))
    : io.maskOrNull(value as string | null)
}

/** A live result as the script sees it. A locator or page result has its own choreography, never this projection. */
function projected(
  out: Exclude<PageOutKind, 'locator' | 'page'>,
  value: unknown,
  io: PageIo,
): unknown {
  switch (out) {
    case 'mask':
      return maskedText(value, io)
    case 'response':
      return maybeResponseOf(value as ScopedLiveResponse | null, io)
    case 'request':
      return requestOf(value as ScopedLiveRequest, io)
    case 'boolean':
    case 'number':
      return value
    case 'void':
      return undefined
    default:
      return assertNever(out, 'PageOutKind')
  }
}

/** One wrapped receiver: the live object its methods run on, and where its actions and child locators are recorded. */
interface Receiver {
  /** Policy key prefix (`''` = the page). */
  readonly name: '' | 'frame' | 'locator'
  readonly live: ScopedLiveLocatorFactory
  readonly io: PageIo
  readonly site: ActionSite
}

/** The table's own implementation of `method`; `null` for one the caller must write out. */
function policyMethod(method: string, policy: PageMethodPolicy, r: Receiver): unknown {
  const { live, io, site } = r
  const what = r.name === '' ? method : `${r.name}.${method}`
  const { out } = policy
  if (policy.deny !== undefined || out === undefined || out === 'page') return null
  const decode = (raw: readonly unknown[]): readonly DecodedArg[] =>
    (policy.args ?? []).map((kind, i) => DECODE[kind](raw[i], io, what))
  const call = (args: readonly DecodedArg[]): unknown => {
    const run: unknown = Reflect.get(live, method)
    if (typeof run !== 'function') throw new Error(`live page has no ${what}`)
    return Reflect.apply(
      run,
      live,
      args.map(a => a.value),
    )
  }
  const recorded = (args: readonly DecodedArg[]) => args.flatMap(a => a.recorded)
  if (out === 'locator')
    return (...raw: unknown[]) => {
      const args = decode(raw)
      const child = childSite(site, method, recorded(args))
      return method === 'frameLocator'
        ? frameOf(call(args) as ScopedLiveLocatorFactory, io, child)
        : locatorOf(call(args) as ScopedLiveLocator, io, child)
    }
  return (...raw: unknown[]) =>
    io.gate(async () => {
      const args = decode(raw)
      if (policy.transcript === true) recordArmActionTranscript(site, method, recorded(args))
      return projected(out, await call(args), io)
    })
}

/**
 * `T` when its members are exactly the table's `Names` (`Extra` is what `T` declares beyond them): a method added to one
 * and not the other is a compile error.
 */
type ExactSurface<T, Names extends keyof T, Extra extends never> = T & {
  readonly [K in Names]: T[K]
} & {
  readonly [K in Extra]: never
}

/** The receiver's frozen members: `written` where a method has its own choreography, else {@link policyMethod}. */
function surfaceOf<T extends object>(r: Receiver, written: Members): T {
  const prefix = r.name === '' ? '' : `${r.name}.`
  const allowed = Object.entries(KOVO_PAGE_POLICY).flatMap(([key, policy]) => {
    const method = key.slice(prefix.length)
    if (policy.deny !== undefined || !key.startsWith(prefix) || method.includes('.')) return []
    const run = written[method] ?? policyMethod(method, policy, r)
    if (run === null) throw new Error(`KOVO_PAGE_POLICY: ${key} has no implementation`)
    return [[method, run] as const]
  })
  const { keyboard } = written
  return Object.freeze({
    ...deniedMembers(r.name),
    ...Object.fromEntries(allowed),
    ...(keyboard === undefined ? {} : { keyboard }),
  }) as T
}

type FactorySurface = ExactSurface<
  KovoLocatorFactory,
  KovoFactoryMethod,
  Exclude<keyof KovoLocatorFactory, KovoFactoryMethod>
>
type LocatorSurface = ExactSurface<
  KovoLocator,
  KovoLocatorMethod,
  Exclude<keyof KovoLocator, KovoLocatorMethod>
>
type PageSurface = ExactSurface<KovoPage, KovoPageMethod, Exclude<keyof KovoPage, KovoPageMethod>>

const frameOf = (
  live: ScopedLiveLocatorFactory,
  io: PageIo,
  site: ActionSite,
): KovoLocatorFactory => surfaceOf<FactorySurface>({ name: 'frame', live, io, site }, {})

function locatorOf(live: ScopedLiveLocator, io: PageIo, site: ActionSite): KovoLocator {
  const locator = surfaceOf<LocatorSurface>(
    { name: 'locator', live, io, site },
    {
      // A `user.secret` placeholder resolves only here: typed as its value, recorded as its label.
      fill: (v: unknown, o?: unknown) =>
        io.gate(() =>
          io.fill(v, site.document, (value, transcript) => {
            const options = timeoutOf(o, 'locator.fill')
            recordArmActionTranscript(site, 'fill', [transcript])
            return live.fill(value, options)
          }),
        ),
      all: () =>
        io.gate(async () =>
          Array.from({ length: await live.count() }, (_, i) =>
            locatorOf(live.nth(i), io, childSite(site, 'nth', [i])),
          ),
        ),
    },
  )
  LOCATOR_HANDLES.set(locator, { live, path: site.path })
  return locator
}

type SelectorShorthand =
  | 'fill'
  | 'click'
  | 'textContent'
  | 'innerText'
  | 'getAttribute'
  | 'waitForSelector'

/**
 * Playwright's page-level selector shorthands: each is the wrapped locator's own method on the selector's first match
 * (what Playwright's page methods act on), so secret custody, masking and the arm transcript are the locator's. One call
 * is one gated host operation: the locator inside it runs ungated.
 */
function selectorShorthands(
  live: ScopedLivePage,
  io: PageIo,
  site: ActionSite,
): Pick<KovoPage, SelectorShorthand> {
  const firstOf = (selector: unknown, on: PageIo): KovoLocator =>
    frameOf(live, on, site).locator(selector).first()
  const inside: PageIo = { ...io, gate: op => op() }
  const act = <T>(selector: unknown, run: (first: KovoLocator) => Promise<T>): Promise<T> =>
    io.gate(async () => run(firstOf(selector, inside)))
  return {
    fill: (selector, value, o) => act(selector, l => l.fill(value, o)),
    click: (selector, o) => act(selector, l => l.click(o)),
    textContent: (selector, o) => act(selector, l => l.textContent(o)),
    innerText: (selector, o) => act(selector, l => l.innerText(o)),
    getAttribute: (selector, name, o) => act(selector, l => l.getAttribute(name, o)),
    waitForSelector: (selector, o) =>
      act(selector, async l => {
        await l.waitFor(o)
        return firstOf(selector, io)
      }),
  }
}

/** `page.on(event, listener)`: the listener hears a masked view of each event. */
function listen(live: ScopedLivePage, io: PageIo, site: ActionSite, raw: readonly unknown[]): void {
  const [event, listener] = raw
  if (typeof listener !== 'function') return misuse('page.on(event, listener) needs a function')
  const fn = listener as (...a: unknown[]) => unknown
  switch (event) {
    case 'dialog':
      return live.on(event, async d => void (await io.callScript(fn, [dialogOf(d, io, site)])))
    case 'console':
      return live.on(event, async m => void (await io.callScript(fn, [consoleMessageOf(m, io)])))
    case 'pageerror':
      return live.on(event, async e => void (await io.callScript(fn, [pageErrorOf(e, io)])))
    default:
      return misuse("page.on supports 'dialog', 'console' and 'pageerror' only")
  }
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
  const page: KovoPage = surfaceOf<PageSurface>(
    { name: '', live, io, site },
    {
      ...selectorShorthands(live, io, site),
      goto: (url: unknown, o?: unknown) =>
        io.gate(async () => {
          const href = io.url(url, PAGE_USAGE)
          const options = navigationOf(o, 'goto')
          const go = () => live.goto(href, options)
          const first = !entered
          if (entered) act('goto', href)
          entered = true
          return maybeResponseOf(await (first ? io.liveEntry(persona, root.custody, go) : go()), io)
        }),
      isClosed: () => live.isClosed(),
      url: () => io.mask(live.url()),
      consoleMessages: () =>
        io.gate(async () => (await live.consoleMessages()).map(m => consoleMessageOf(m, io))),
      pageErrors: () => io.gate(async () => (await live.pageErrors()).map(e => pageErrorOf(e, io))),
      waitForURL: (m: unknown, o?: unknown) => io.gate(() => waitForUrlOf(live, m, o, io)),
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
      } satisfies Record<KovoKeyboardMethod, unknown>),
      on: (...raw: unknown[]) => listen(live, io, site, raw),
      route: (pattern: unknown, handler: unknown) =>
        io.gate(async () => {
          if (typeof pattern !== 'string')
            misuse('route(pattern): pattern must be a glob string', ROUTE_USAGE)
          if (typeof handler !== 'function')
            misuse('route(pattern, handler) needs a function', ROUTE_USAGE)
          const fn = handler as (...a: unknown[]) => unknown
          const glob = io.matcher(pattern, 'route pattern').hostMatcher
          act('route', glob)
          await live.route(glob, async r => {
            await io.callScript(fn, [routeOf(r, io, site)])
          })
        }),
    },
  )
  return page
}

/**
 * The round's live pages per `kovo.users` persona: the required browser binding of `kovoUsersApi`. An unbound run
 * browser is a port whose `newPage` / `waitForPage` reject with `browser_unavailable` (never an optional member).
 */
export interface UserPagesPort {
  readonly newPage: (persona: string, options: unknown) => Promise<KovoPage>
  readonly pages: (persona: string) => readonly KovoPage[]
  readonly waitForPage: (persona: string, options: unknown) => Promise<KovoPage>
  /** `user.fetch(req, init)` as `persona` over a request this round's pages captured (fails closed on anything else). */
  readonly replayRequest: (persona: string, input: unknown, init: unknown) => ProveHttpRequest
}

/** The round's owner view of {@link UserPagesPort}: `closeAll` runs once on round teardown (`state.deferred`). */
interface RoundUserPages extends UserPagesPort {
  /** Read every page still open, before the round's abort tears it down. */
  readonly readOpenPages: () => Promise<void>
  readonly closeAll: () => Promise<void>
}

interface RoundUserPagesDeps extends PageIoDeps {
  /** The round's browser: each page opens in the round's universe, on its jar and exchange ledger. */
  readonly browser: RoundBrowser
  readonly custody: Pick<
    ProveBrowserCustody,
    'resolveUrl' | 'resolveText' | 'resolveMatcher' | 'releaseReplay' | 'openWriteSeal'
  >
  /** The principal behind a persona's pages: whoever drives a page is who its plaintext is released to. */
  readonly recipientOf: (persona: string) => NonceRecipient
  /** The round's `browserExecNonce` plaintexts so far, in mint order: a page arms the latest one at its first `goto`. */
  readonly dialogNonces: () => readonly string[]
  /** Told each time a page wanted to change data in the lab's Firestore, and why that did not leave. */
  readonly onHeldBack: (reason: string) => void
  /** An explore round's HAR, wire-index and script-chunk files for each page; a proof round keeps none. */
  readonly capture: LivePageCapture
  /** Reads what an open page shows into the run's marker trace (`renderedDomReaderOf`); never rejects. */
  readonly readRenderedDom: RenderedDomReader
  /** Round cancellation: its abort tears every open page (and its Chromium lease) down. */
  readonly signal: AbortSignal
}

/** One open live page of a persona: `root` pages own their Chromium lease; popups die with their root's context. */
interface TrackedPage {
  readonly persona: string
  readonly live: ScopedLivePage
  readonly page: KovoPage
  readonly root: boolean
  readonly custody: LiveNavCustody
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

/**
 * `io` for one root page and its popups: each page call that settles after the page's seal refused a request throws that
 * refusal, whatever the call itself answered (a page only sees its own request fail, or a timeout).
 */
const sealedPageIo = (io: PageIo, seal: LivePageWriteSeal): PageIo => ({
  ...io,
  gate: op =>
    io.gate(async () => {
      const settled = await op().then(
        value => ({ ok: true, value }) as const,
        (error: unknown) => ({ ok: false, error }) as const,
      )
      const refused = seal.refused()
      if (refused !== null) throw refused
      if (!settled.ok) throw settled.error
      return settled.value
    }),
})

const NEW_PAGE_USAGE =
  "await user.newPage({ viewport: { width: 390, height: 844 }, locale: 'de-DE' }) (both optional)"
const isPixels = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v > 0

/** `user.newPage(options?)`: Playwright's own `viewport` / `locale` context options, nothing else. */
function emulationOf(raw: unknown): LivePageEmulation {
  const o = optionsOf(raw, ['viewport', 'locale'], 'user.newPage')
  const size =
    o.viewport === undefined ? null : optionsOf(o.viewport, ['width', 'height'], 'viewport')
  const { width, height } = size ?? {}
  if (size !== null && !(isPixels(width) && isPixels(height)))
    misuse('user.newPage: viewport needs a whole positive width and height', NEW_PAGE_USAGE)
  const locale = o.locale === undefined ? null : stringArg(o.locale, 'user.newPage locale')
  if (locale !== null && !isLocale(locale))
    misuse(`user.newPage: "${locale}" is not a BCP 47 locale`, NEW_PAGE_USAGE)
  return { viewport: isPixels(width) && isPixels(height) ? { width, height } : null, locale }
}

function isLocale(tag: string): boolean {
  try {
    return Intl.getCanonicalLocales(tag).length === 1
  } catch (err) {
    if (err instanceof RangeError) return false
    throw err
  }
}

/** What a captured request replays in when `persona` sends it. */
const replayContextOf = (
  deps: RoundUserPagesDeps,
  roundId: string,
  persona: string,
): PageRequestReplayContext => ({
  roundId,
  allowedOrigins: [deps.origin, ...deps.origins],
  uncoveredOrigins: deps.uncoveredOrigins,
  release: planes => deps.custody.releaseReplay(planes, deps.recipientOf(persona)),
})

function boundUserPages(port: RoundBrowserPort, deps: RoundUserPagesDeps): RoundUserPages {
  const round = openPageIoRound()
  const open = new Set<TrackedPage>()
  const waiters = new Set<PageWaiter>()
  /** The page registry of one root lease: its popups answer to the same write seal. */
  const registryOf = (pageIo: PageIo): PageRegistry => {
    const registry: PageRegistry = {
      track: (persona, live, root, custody) => {
        const close = async (): Promise<void> => {
          if (!live.isClosed()) await deps.readRenderedDom(live, custody)
          await live.close()
        }
        const page = pageOf({ ...live, close }, persona, pageIo, registry, { root, custody })
        const entry: TrackedPage = { persona, live, root, page, custody }
        open.add(entry)
        deps.emitCounter(root ? 'coding_prove.live_page.opened' : 'coding_prove.live_page.popup')
        for (const w of [...waiters])
          if (w.persona === persona) w.settle({ ok: true, page: entry.page })
        return entry.page
      },
    }
    return registry
  }
  const openOf = (persona: string): TrackedPage[] => {
    for (const e of open) if (e.live.isClosed()) open.delete(e)
    return [...open].filter(e => e.persona === persona)
  }
  return Object.freeze({
    newPage: (persona: string, options: unknown) =>
      deps.gate(async () => {
        const emulation = emulationOf(options)
        const seal = deps.custody.openWriteSeal()
        const live: HostScopedLivePage = await port.openLivePage(persona, {
          signal: deps.signal,
          requestGuard: seal.requestGuard,
          dialogNonces: deps.dialogNonces,
          onHeldBack: deps.onHeldBack,
          entry: { kind: 'navigate' },
          jar: 'round',
          emulation,
          capture: deps.capture,
        })
        const refused = seal.refused()
        if (refused !== null) {
          await live.close()
          throw refused
        }
        const io = pageIoOf(deps, round, deps.recipientOf(persona))
        return registryOf(sealedPageIo(io, seal)).track(persona, live, true, live.navCustody)
      }),
    pages: (persona: string) => Object.freeze(openOf(persona).map(e => e.page)),
    replayRequest: (persona: string, input: unknown, init: unknown) =>
      resolvePageRequestReplay(input, init, replayContextOf(deps, round.roundId, persona)),
    waitForPage: (persona: string, options: unknown) =>
      deps.gate(() => {
        const timeout =
          timeoutOf(options, "user.waitForEvent('page')").timeout ?? PLAYWRIGHT_DEFAULT_TIMEOUT_MS
        const done = Promise.withResolvers<KovoPage>()
        // Playwright semantics: `timeout: 0` disables the timeout; round exit still settles the waiter.
        const timer =
          timeout === 0
            ? undefined
            : setTimeout(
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
    readOpenPages: async () => {
      const shown = [...open].filter(e => !e.live.isClosed())
      await Promise.all(shown.map(e => deps.readRenderedDom(e.live, e.custody)))
    },
    closeAll: async () => {
      const ended = pageError(
        "the round ended before user.waitForEvent('page') saw a page",
        'live_page_round_ended',
      )
      for (const w of [...waiters]) w.settle({ ok: false, error: ended })
      const roots = [...open].filter(e => e.root)
      open.clear()
      const closed = await Promise.allSettled(roots.map(e => e.live.close()))
      round.dispose()
      const failed = closed.find(c => c.status === 'rejected')
      if (failed !== undefined) throw failed.reason
    },
  })
}

const pageError = (problem: string, code: ProveSandboxMisuseCode): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`live page: ${problem}`, PAGE_USAGE, code)

/** A run without a rendered browser: every page entry rejects with the typed `browser_unavailable` misuse. */
function unavailableUserPages(reason: string, deps: RoundUserPagesDeps): RoundUserPages {
  const unavailable = async (): Promise<never> => {
    deps.emitCounter('coding_prove.browser.unavailable')
    throw pageError(
      `this run has no rendered browser bound (${reason}); use user.fetch instead`,
      'browser_unavailable',
    )
  }
  return Object.freeze({
    newPage: unavailable,
    pages: () => Object.freeze([]),
    waitForPage: unavailable,
    // No page of this round ever captured a request: every replay input fails closed as foreign.
    replayRequest: (persona: string, input: unknown, init: unknown) =>
      resolvePageRequestReplay(input, init, replayContextOf(deps, `unbound:${reason}`, persona)),
    readOpenPages: async () => undefined,
    closeAll: async () => undefined,
  })
}

/** The round's live pages over its browser binding (bound: real `openLivePage` pages; unavailable: fail closed). */
export function roundUserPages(deps: RoundUserPagesDeps): RoundUserPages {
  const { browser } = deps
  switch (browser.kind) {
    case 'bound':
      return boundUserPages(browser.port, deps)
    case 'unavailable':
      return unavailableUserPages(browser.reason, deps)
    default:
      return assertNever(browser, 'RoundBrowser')
  }
}
