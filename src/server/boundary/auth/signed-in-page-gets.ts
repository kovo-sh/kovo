/**
 * The `GET`s a signed-in page sent itself, as places where the app may tell its session from a signed-out request. A
 * single-page app answers its default check page with the same shell either way; its own API requests do differ. Kovo
 * asks only what the page asked (never an invented path or a path list), and a `GET` listed here proves nothing yet:
 * the check replays it with and without the session (`persona-auth-probe.ts`).
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'

/** A document or a script's own request; a script, style, image or font is page furniture, never asked again. */
export function isPageOrData(resourceType: string | undefined): boolean {
  return (
    resourceType === undefined ||
    resourceType === 'document' ||
    resourceType === 'xhr' ||
    resourceType === 'fetch'
  )
}

/** Whether the body of a request holds one of the values Kovo entered into the sign-in form. */
export const carriesTyped = (exchange: CapturedExchange, typed: readonly string[]): boolean =>
  requestBodySlots(exchange).some(([, value]) => value !== '' && typed.includes(value))

/** Where the sign-in is: the first accepted request that carries a typed value; -1 when no captured one does. */
export const signInIndex = (
  exchanges: readonly CapturedExchange[],
  typed: readonly string[],
): number =>
  exchanges.findIndex(
    exchange =>
      exchange.method.toUpperCase() !== 'GET' &&
      (exchange.status ?? 0) < 400 &&
      carriesTyped(exchange, typed),
  )

/**
 * URLs of the `GET`s answered `2xx` after the sign-in ({@link signInIndex}), each once, in page order. Empty when none was captured. A
 * `GET` the signed-out page was already answered `2xx` on comes last: it is often public, but may also answer a visitor
 * with an empty user, which only the comparison can tell.
 */
export function signedInPageGets(
  exchanges: readonly CapturedExchange[],
  typed: readonly string[],
): string[] {
  const signIn = signInIndex(exchanges, typed)
  if (signIn === -1) return []
  const signedOut = new Set<string>()
  const signedIn = new Set<string>()
  for (const [at, { method, url, status, resourceType }] of exchanges.entries())
    if (
      method.toUpperCase() === 'GET' &&
      isHttp2xxStatus(status ?? null) &&
      isPageOrData(resourceType)
    )
      (at > signIn ? signedIn : signedOut).add(url)
  const urls = [...signedIn]
  return [...urls.filter(url => !signedOut.has(url)), ...urls.filter(url => signedOut.has(url))]
}

/** A page of the app, by its address and path. */
export interface AppPage {
  readonly origin: CanonicalOrigin
  readonly path: string
}

/**
 * The pages of `urls` on `origins` that can be a persona's saved check page, in the order of `urls`: not `checked` (it told
 * nothing), a path that a verify path may hold, and free of credentials (`isSecretFree`), because it is stored and shown.
 */
export function witnessPagesOn(
  urls: readonly string[],
  origins: readonly CanonicalOrigin[],
  checked: AppPage,
  isSecretFree: (path: string) => boolean,
): AppPage[] {
  const pages = new Map<string, AppPage>()
  for (const raw of urls) {
    const url = URL.parse(raw)
    const origin = origins.find(own => own === url?.origin)
    if (url === null || origin === undefined) continue
    const path = `${url.pathname}${url.search}`
    const savable =
      path.length <= SESSION_LIVENESS_BUDGET.maxVerifyPathChars &&
      !path.startsWith('//') &&
      !path.includes('\\')
    const isChecked = origin === checked.origin && path === checked.path
    if (savable && !isChecked && isSecretFree(path)) pages.set(`${origin}${path}`, { origin, path })
  }
  return [...pages.values()]
}
