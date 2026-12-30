/**
 * What a sign-in browser may do once its page has asked the app's own sign-in service in the lab, Firebase's
 * (`layer: boundary`), for `form-login-write-guard.ts`. The service answers with tokens, known here by the fields that held
 * them (`firebaseTokensOf`). An app may swap one for a cookie of its own: that is one write to the app, which carries a token as
 * a value of its URL or body. Nothing else of the page's writes, and a token goes nowhere but to the app and back to the service.
 */
import type { SignInRequest } from './sign-in-write-surface.ts'

export const ACCOUNT_SERVICE_ASKED =
  "the app's own sign-in service had been asked, and after that only one write leaves, with a token the service gave in its " +
  'URL or body'
export const TOKEN_LEAVES =
  "it carried a token of the app's own sign-in service, which only the app and that service get"

export class AccountServiceTokens {
  /** Null until the password left for the service, and again after it answered with an error. */
  #given: ReadonlySet<string> | null = null

  /** Whether the service may have signed the account in: it was asked, and gave no error. */
  get asked(): boolean {
    return this.#given !== null
  }

  given(): readonly string[] {
    return [...(this.#given ?? [])]
  }

  ask(): void {
    this.#given ??= new Set()
  }

  answered(status: number, tokens: readonly string[]): void {
    this.#given = status >= 400 ? null : new Set(tokens)
  }

  /** Whether `request` is the hand-off: a token is a whole value of its URL or body. */
  handsOver({ carried }: SignInRequest): boolean {
    return this.given().some(token => carried.has(token))
  }

  /** Whether a token stands anywhere in `request`. */
  standsIn({ url, headers, carried }: SignInRequest): boolean {
    const texts = [url.href, ...headers.flat(), ...carried]
    return this.given().some(token => texts.some(text => text.includes(token)))
  }
}
