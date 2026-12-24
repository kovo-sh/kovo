/**
 * What a `form_login` browser may write over HTTP on the app's own origins (`layer: boundary`). A run signs in again with
 * this browser mid-run, so a page's own background writes (a long-polling socket fallback, telemetry, any API call) would
 * reach the sealed live target unjudged. Reads pass; a write passes only as the sign-in itself:
 *   - a form submit: a navigation of a page's main frame (SSO `POST` bindings and consent pages type nothing);
 *   - a script's sign-in call: a body field (urlencoded, multipart or JSON leaf) equal to the value the driver typed last,
 *     which is the password on a one-page form and the identifier or code on a step of its own.
 * Every other write is refused, whatever its path. A framed form submit is no navigation of the page: Engine.IO's JSONP
 * polling writes that way.
 *
 * The route guard sees the page's request and decides; the loopback proxy sees only method and URL, so it forwards a
 * plaintext write only against the single-use pass the guard left for it. A redirect that repeats a write (307 / 308)
 * never comes back to the guard, holds no pass and is refused.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseMultipartFields } from '../../protocol/codecs/rest.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'

/** The Playwright `Request` surface a write is judged by; what a driver does not expose proves nothing. */
export interface RoutedSignInRequest {
  url(): string
  method?(): string
  headers?(): Record<string, string>
  postDataBuffer?(): Buffer | null
  isNavigationRequest?(): boolean
  frame?(): { parentFrame(): unknown }
}

type SignInPhase =
  | { readonly kind: 'opening' }
  | { readonly kind: 'typed'; readonly value: string }
  /** Signed in, and the operator's own command drives the page (`persona-checkout.ts`). */
  | { readonly kind: 'operator_step' }

/** Sign-in scripts trim and lower-case an identifier before they send it. */
const comparable = (value: string): string => value.trim().toLowerCase()

function isMainFrameNavigation(request: RoutedSignInRequest): boolean {
  if (request.isNavigationRequest?.() !== true) return false
  try {
    return request.frame?.().parentFrame() === null
  } catch {
    return false // Playwright has no frame for it yet (a popup): nothing attests which page navigates.
  }
}

function bodyCarries(request: RoutedSignInRequest, typed: string): boolean {
  const bodyText = request.postDataBuffer?.()?.toString('utf8')
  if (!bodyText || comparable(typed) === '') return false
  const headers = request.headers?.() ?? {}
  const values =
    parseMultipartFields({ headers, bodyText })?.map(([, value]) => value) ??
    requestBodySlots({ requestHeaders: headers, requestBody: bodyText }).map(([, value]) => value)
  return values.some(value => comparable(value) === comparable(typed))
}

const passOf = (method: string, url: URL): string =>
  `${method.toUpperCase()} ${url.origin}${url.pathname}${url.search}`

/** The writes of ONE scripted sign-in: its driver says what it types, the route guard asks, the proxy redeems. */
export class SignInWrites {
  #phase: SignInPhase = { kind: 'opening' }
  /** Plaintext writes the route guard let go and the proxy has not forwarded yet. */
  readonly #passes: string[] = []

  /** Called before the value reaches the page: some pages submit on the last character. */
  typing(value: string): void {
    this.#phase = { kind: 'typed', value }
  }

  beginOperatorStep(): void {
    this.#phase = { kind: 'operator_step' }
  }

  /** Whether the page's request is a read, or a write of the sign-in itself. */
  admits(request: RoutedSignInRequest): boolean {
    if (isReplaySafeReadMethod(request.method?.() ?? 'GET')) return true
    const phase = this.#phase
    switch (phase.kind) {
      case 'opening':
        return isMainFrameNavigation(request)
      case 'typed':
        return isMainFrameNavigation(request) || bodyCarries(request, phase.value)
      case 'operator_step':
        return true
      default:
        return assertNever(phase)
    }
  }

  /** Right before the browser sends an admitted request. The proxy never sees inside an `https:` tunnel. */
  release(method: string, url: URL): void {
    if (url.protocol === 'http:' && !isReplaySafeReadMethod(method))
      this.#passes.push(passOf(method, url))
  }

  /** Whether the proxy may forward this plaintext request; a write spends its pass. */
  redeem(method: string, url: URL): boolean {
    if (isReplaySafeReadMethod(method)) return true
    const at = this.#passes.indexOf(passOf(method, url))
    if (at === -1) return false
    this.#passes.splice(at, 1)
    return true
  }
}
