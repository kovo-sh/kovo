/**
 * What a sign-in browser may do once its page has asked the app's own sign-in service in the lab, Firebase's
 * (`layer: boundary`), for `form-login-write-guard.ts`. The service answers with tokens, known here by the fields that held
 * them (`firebaseTokensOf`). An app may swap one for a cookie of its own, or make the person there: that is one write to the
 * app, which carries a token as its `Authorization` or as a value of its query or body, never in its path. Nothing else of the
 * page's writes, and a token goes nowhere but to the app and back to the service.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { searchSecrets } from '../egress/secret-search.ts'
import { handsOverToken, isTokenLine, type SignInRequest } from './sign-in-write-surface.ts'

export const ACCOUNT_SERVICE_ASKED =
  "the app's own sign-in service had been asked, and after that only one write leaves, with a token the service gave, as " +
  'its `Authorization` or as a value of its query or body'
const TOKEN_LEAVES =
  "it carried a token of the app's own sign-in service, which only the app and that service get"
const UNREADABLE =
  'its address has a malformed percent escape, so nobody can tell whether it holds a token of the ' +
  "app's own sign-in service"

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

  /** A renewal gave more of them; the ones before stay tokens. */
  renewed(tokens: readonly string[]): void {
    this.#given = new Set([...this.given(), ...tokens])
  }

  /** Whether `request` is the hand-off: it hands over the session this sign-in made. */
  handsOver(request: SignInRequest): boolean {
    return handsOverToken(request, this.given())
  }

  /** Whether a credential header is that same session, and so no other authority. */
  signs(line: readonly [string, string]): boolean {
    return isTokenLine(line, this.given())
  }

  /** Why `request` may go to no outside host: a token stands in it, or may. The lab's stand-ins are searched the same way. */
  leakIn({ url, headers, carried }: SignInRequest): string | null {
    // A header may stand twice, and a map keeps one of the two.
    const texts = [...headers.map(([, value]) => value), ...carried]
    const body = { kind: 'texts', texts } as const
    const found = searchSecrets(url.href, new Map(headers), body, this.given())
    switch (found) {
      case 'clean':
        return null
      case 'secret':
        return TOKEN_LEAVES
      case 'undecodable':
        return UNREADABLE
      default:
        return assertNever(found, 'SecretSearch')
    }
  }
}
