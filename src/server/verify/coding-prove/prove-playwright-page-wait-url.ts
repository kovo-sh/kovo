/**
 * `page.waitForURL(predicate)` (`layer: verify`) for the live Playwright page surface (`prove-playwright-page.ts`).
 *
 *   await Promise.all([page.waitForURL(url => url.searchParams.has('code')), page.getByRole('button').click()])
 *
 * Playwright tests a URL predicate synchronously on every navigation; a realm callback is entered only through the
 * round's async, watchdog-bounded `callScript`, so the host drives the same contract as an explicit loop: test the
 * page's current URL, else wait (through the boundary's own synchronous matcher) for the next URL that differs from the
 * one last tested, and test that. A URL the page has already left before the host saw it is never tested (Playwright
 * semantics on the URLs the page actually holds). Once a URL matches, the page waits for `waitUntil` (default `load`;
 * `commit` returns at once) under the same overall timeout. The predicate receives a WHATWG `URL` of the masked URL
 * (minted plaintext stays host-custodied).
 */
import type {
  LiveNavigationOptions,
  ScopedLivePage,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'

/** Playwright's own default action / wait timeout (used when the call passes no `timeout`). */
export const PLAYWRIGHT_DEFAULT_TIMEOUT_MS = 30_000

export interface UrlPredicateWait {
  readonly live: Pick<ScopedLivePage, 'url' | 'waitForURL' | 'waitForLoadState'>
  /** The script predicate's truthiness for one masked URL (entered through the round's `callScript`). */
  readonly test: (url: URL) => Promise<boolean>
  readonly mask: (text: string) => string
  readonly options: LiveNavigationOptions
}

const hrefOf = (raw: string): string => URL.parse(raw)?.href ?? raw

/** Resolve once the page's URL satisfies the predicate (see the module doc); rejects on timeout like Playwright. */
export async function waitForUrlPredicate(w: UrlPredicateWait): Promise<void> {
  const total = w.options.timeout ?? PLAYWRIGHT_DEFAULT_TIMEOUT_MS
  // Playwright's `timeout: 0` disables the timeout.
  const deadline = total === 0 ? null : Date.now() + total
  const remaining = (): number => {
    if (deadline === null) return 0
    const left = deadline - Date.now()
    if (left > 0) return left
    const err = new Error(`page.waitForURL: Timeout ${total}ms exceeded.`)
    err.name = 'TimeoutError'
    throw err
  }
  let seen = hrefOf(w.live.url())
  while (!(await w.test(new URL(w.mask(seen))))) {
    let next = seen
    await w.live.waitForURL(
      url => {
        if (url.href === seen) return false
        next = url.href
        return true
      },
      { timeout: remaining(), waitUntil: 'commit' },
    )
    seen = next
  }
  const until = w.options.waitUntil ?? 'load'
  if (until !== 'commit') await w.live.waitForLoadState(until, { timeout: remaining() })
}
