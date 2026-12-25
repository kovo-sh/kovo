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
function isPageOrData(resourceType: string | undefined): boolean {
  return (
    resourceType === undefined ||
    resourceType === 'document' ||
    resourceType === 'xhr' ||
    resourceType === 'fetch'
  )
}

/**
 * URLs of the `GET`s answered `2xx` after the sign-in, each once, in page order. `typed` are the values Kovo entered into
 * the sign-in form: the first accepted request that carries one is the sign-in. Empty when no captured request does. A
 * `GET` the signed-out page was already answered `2xx` on comes last: it is often public, but may also answer a visitor
 * with an empty user, which only the comparison can tell.
 */
export function signedInPageGets(
  exchanges: readonly CapturedExchange[],
  typed: readonly string[],
): string[] {
  const entered = new Set(typed.filter(value => value.length > 0))
  const signedOut = new Set<string>()
  const signedIn = new Set<string>()
  let signInSent = false
  for (const exchange of exchanges) {
    if (exchange.method.toUpperCase() === 'GET') {
      if (isHttp2xxStatus(exchange.status ?? null) && isPageOrData(exchange.resourceType))
        (signInSent ? signedIn : signedOut).add(exchange.url)
    } else if (requestBodySlots(exchange).some(([, value]) => entered.has(value))) {
      signInSent ||= (exchange.status ?? 0) < 400
    }
  }
  const urls = [...signedIn]
  return [...urls.filter(url => !signedOut.has(url)), ...urls.filter(url => signedOut.has(url))]
}

/**
 * The paths of `urls` on `origin` that can be a persona's saved check page: not `checkedPath` (it told nothing), one a
 * verify path may hold, and free of credentials (`isSecretFree`), because the path is stored and shown.
 */
export function witnessPathsOn(
  urls: readonly string[],
  origin: CanonicalOrigin,
  checkedPath: string,
  isSecretFree: (path: string) => boolean,
): string[] {
  const paths = new Set<string>()
  for (const raw of urls) {
    const url = URL.parse(raw)
    if (url === null || url.origin !== origin) continue
    const path = `${url.pathname}${url.search}`
    const savable =
      path.length <= SESSION_LIVENESS_BUDGET.maxVerifyPathChars &&
      !path.startsWith('//') &&
      !path.includes('\\')
    if (savable && path !== checkedPath && isSecretFree(path)) paths.add(path)
  }
  return [...paths]
}
