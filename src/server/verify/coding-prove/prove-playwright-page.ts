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
 * leaving the page is masked back to handles (`prove-playwright-page-io.ts`). The `KovoPage` / `KovoLocator` wrapper
 * itself lives in `prove-playwright-page-wrap.ts` and is shared with `kovo.crossSite().newPage()`.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import type {
  HostScopedLivePage,
  LivePageEmulation,
  ScopedLivePage,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import type { LivePageCapture } from '../../boundary/browser/scoped-browser-grant.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ProveBrowserCustody } from './prove-browser.ts'
import type { RoundBrowser, RoundBrowserPort } from './prove-round-browser.ts'
import type { LivePageWriteSeal } from './prove-live-page-write-seal.ts'
import {
  PAGE_USAGE,
  pageIoOf,
  stringArg,
  type PageIo,
  type PageIoDeps,
} from './prove-playwright-page-io.ts'
import { misuse, optionsOf, timeoutOf } from './prove-playwright-page-call.ts'
import { pageOf, type KovoPage, type PageRegistry } from './prove-playwright-page-wrap.ts'
import { ProveSandboxApiMisuseError, type ProveHttpRequest } from './prove-sandbox-api.ts'
import { resolvePageRequestReplay } from './prove-page-request-replay.ts'
import { PLAYWRIGHT_DEFAULT_TIMEOUT_MS } from './prove-playwright-page-wait-url.ts'

export type { KovoPage }

/**
 * The round's live pages per `kovo.users` persona: the required browser binding of `kovoUsersApi`. An unbound run
 * browser is a port whose `newPage` / `waitForPage` reject with `browser_unavailable` (never an optional member).
 */
export interface UserPagesPort {
  readonly newPage: (persona: string, options: unknown) => Promise<KovoPage>
  readonly pages: (persona: string) => readonly KovoPage[]
  readonly waitForPage: (persona: string, options: unknown) => Promise<KovoPage>
  /** `user.fetch(req, init)` over a request this round's pages captured (fails closed on anything else). */
  readonly replayRequest: (input: unknown, init: unknown) => ProveHttpRequest
}

/** The round's owner view of {@link UserPagesPort}: `closeAll` runs once on round teardown (`state.deferred`). */
interface RoundUserPages extends UserPagesPort {
  readonly closeAll: () => Promise<void>
}

interface RoundUserPagesDeps extends PageIoDeps {
  /** The round's browser: each page opens in the round's universe, on its jar and exchange ledger. */
  readonly browser: RoundBrowser
  readonly custody: Pick<ProveBrowserCustody, 'resolveUrl' | 'resolveText' | 'openWriteSeal'>
  /** Host-minted nonces the passive dialog observer watches when a page opens (`browserExecNonce` plaintexts). */
  readonly dialogNonces: () => readonly string[]
  /** An explore round's HAR, wire-index and script-chunk files for each page; a proof round keeps none. */
  readonly capture: LivePageCapture
  /** Round cancellation: its abort tears every open page (and its Chromium lease) down. */
  readonly signal: AbortSignal
}

/** One open live page of a persona: `root` pages own their Chromium lease; popups die with their root's context. */
interface TrackedPage {
  readonly persona: string
  readonly live: ScopedLivePage
  readonly page: KovoPage
  readonly root: boolean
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

function boundUserPages(port: RoundBrowserPort, deps: RoundUserPagesDeps): RoundUserPages {
  const io = pageIoOf(deps)
  const open = new Set<TrackedPage>()
  const waiters = new Set<PageWaiter>()
  /** The page registry of one root lease: its popups answer to the same write seal. */
  const registryOf = (pageIo: PageIo): PageRegistry => {
    const registry: PageRegistry = {
      track: (persona, live, root, custody) => {
        const page = pageOf(live, persona, pageIo, registry, { root, custody })
        const entry: TrackedPage = { persona, live, root, page }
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
          dialogNonces: deps.dialogNonces(),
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
        return registryOf(sealedPageIo(io, seal)).track(persona, live, true, live.navCustody)
      }),
    pages: (persona: string) => Object.freeze(openOf(persona).map(e => e.page)),
    replayRequest: (input: unknown, init: unknown) =>
      resolvePageRequestReplay(input, init, {
        roundId: io.roundId,
        allowedOrigins: [deps.origin, ...deps.origins],
      }),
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
    closeAll: async () => {
      const ended = pageError(
        "the round ended before user.waitForEvent('page') saw a page",
        'live_page_round_ended',
      )
      for (const w of [...waiters]) w.settle({ ok: false, error: ended })
      const roots = [...open].filter(e => e.root)
      open.clear()
      const closed = await Promise.allSettled(roots.map(e => e.live.close()))
      io.dispose()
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
    // No page of this round ever captured a request: every replay input fails closed as foreign.
    replayRequest: (input: unknown, init: unknown) =>
      resolvePageRequestReplay(input, init, {
        roundId: `unbound:${reason}`,
        allowedOrigins: [deps.origin, ...deps.origins],
      }),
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
