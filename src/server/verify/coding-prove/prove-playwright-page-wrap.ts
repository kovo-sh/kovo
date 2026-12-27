/**
 * Shared Playwright `KovoPage` / `KovoLocator` sandbox wrapper (`layer: verify`), one for `user.newPage()` and
 * `kovo.crossSite().newPage()`. The method table `KOVO_PAGE_POLICY` (`prove-page-policy.ts`) drives it: an allowed method
 * decodes its arguments (`DECODE`), records its action, calls the live page and projects the result; a denied one
 * refuses with its runnable replacement; anything else does not exist. Only methods with their own choreography
 * (entry `goto`, secret `fill`, event listeners, predicates) are written out.
 */
import { NO_LIVE_LEASE } from '../../boundary/browser/scoped-browser-live-attest.ts'
import type {
  LiveNavCustody,
  ScopedLiveLocator,
  ScopedLiveLocatorFactory,
  ScopedLivePage,
  ScopedLiveRequest,
  ScopedLiveResponse,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  KOVO_PAGE_POLICY,
  renderKovoPagePolicyDts,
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
  recordArmActionTranscript,
  timeoutOf,
  type ActionSite,
} from './prove-playwright-page-call.ts'
import { PAGE_USAGE, stringArg, type PageIo } from './prove-playwright-page-io.ts'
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

/** The page surface's `kovo.d.ts` text, rendered from the same table the wrapper is built from. */
export const KOVO_PAGE_DECLARATIONS: string = renderKovoPagePolicyDts()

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
          const glob = io.text(pattern, 'route pattern')
          act('route', glob)
          await live.route(glob, async r => {
            await io.callScript(fn, [routeOf(r, io, site)])
          })
        }),
    },
  )
  return page
}
