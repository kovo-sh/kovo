/**
 * What a sign-in browser may do once its page has asked the app's own sign-in service in the lab, Firebase's
 * (`layer: boundary`), for `form-login-write-guard.ts`. The service answers with tokens, known here by the fields that held
 * them (`firebaseTokensOf`). An app may swap one for a cookie of its own, or make the person there: that is one write to the
 * app, which carries a token as its `Authorization` or as a value of its query or body, never in its path. An app may do that
 * in two places of its code, so once the app took that write without an error the same one may leave again, to the same
 * address with the same method and with a token of this sign-in, the first or a renewed one. Nothing else of the page's writes,
 * and a token goes nowhere but to the app and back to the service. Beside that, the lab's Firestore: a page may read there at any time,
 * and change data from the first token on until the sign-in is over.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { changeNotNow } from '../egress/lab-firestore-changes.ts'
import { askedAtFirestore, asksFirestore } from '../egress/lab-firestore-service.ts'
import { searchSecrets } from '../egress/secret-search.ts'
import {
  credentialHeaderLines,
  handsOverToken,
  isTokenLine,
  type SignInRequest,
} from './sign-in-write-surface.ts'

export const ACCOUNT_SERVICE_ASKED =
  "the app's own sign-in service had been asked, and after that only one write leaves, with a token the service gave, as " +
  'its `Authorization` or as a value of its query or body'
const TOKEN_LEAVES =
  "it carried a token of the app's own sign-in service, which only the app and that service get"
const UNREADABLE =
  'its address has a malformed percent escape, so nobody can tell whether it holds a token of the ' +
  "app's own sign-in service"

/** The app's hand-off of a token. One that the app answered with an error is none: the next one is the first again. */
type HandOff =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'under_way' | 'taken' | 'lost'
      readonly method: string
      /** `origin + pathname` */
      readonly address: string
    }

/** What a write of the page is beside the hand-off before it. */
export type AfterHandOff =
  /** No hand-off stands before it: the rules for the first one hold. */
  | { readonly kind: 'first' }
  /** The same hand-off once more; `waits`: the first one has no answer yet. */
  | { readonly kind: 'again' | 'waits' }
  | { readonly kind: 'refused'; readonly reason: string }

const addressOf = ({ origin, pathname }: URL): string => origin + pathname

export class AccountServiceTokens {
  /** Null until the password left for the service, and again after it answered with an error. */
  #given: ReadonlySet<string> | null = null
  #handOff: HandOff = { kind: 'none' }

  /** Whether the service may have signed the account in: it was asked, and gave no error. */
  get asked(): boolean {
    return this.#given !== null
  }

  /** Whether the app answered a hand-off without an error. */
  get taken(): boolean {
    return this.#handOff.kind === 'taken'
  }

  given(): readonly string[] {
    return [...(this.#given ?? [])]
  }

  ask(): void {
    this.#given ??= new Set()
  }

  answered(status: number, tokens: readonly string[]): void {
    this.#given = status >= 400 ? null : new Set(tokens)
    this.#handOff = { kind: 'none' }
  }

  /** A renewal gave more of them; the ones before stay tokens. */
  renewed(tokens: readonly string[]): void {
    this.#given = new Set([...this.given(), ...tokens])
  }

  /** Whether `request` only reads at the lab's Firestore, by POST too. */
  readsData({ destination, method, url }: SignInRequest): boolean {
    const ofData = destination === 'account_service' && asksFirestore(url)
    return ofData && askedAtFirestore(method, url).kind === 'read'
  }

  /** Why a request to the lab's Firestore may not leave now, or never; null when only the lab's route has to judge it. */
  refusedAsData({ method, url }: SignInRequest, isOver: boolean): string | null {
    const asked = askedAtFirestore(method, url)
    if (asked.kind !== 'change') return asked.kind === 'refused' ? asked.reason : null
    if (isOver) return changeNotNow('after')
    return this.given().length > 0 ? null : changeNotNow('before')
  }

  /** Whether `request` is the hand-off: it hands over the session this sign-in made. */
  handsOver(request: SignInRequest): boolean {
    return handsOverToken(request, this.given())
  }

  /** `request`, a hand-off, leaves now. */
  handingOver({ method, url }: SignInRequest): void {
    this.#handOff = { kind: 'under_way', method, address: addressOf(url) }
  }

  /** What became of the hand-off under way; `status`: null when it got no answer. */
  handedOver(status: number | null): void {
    if (this.#handOff.kind !== 'under_way') return
    if (status !== null && status >= 400) this.#handOff = { kind: 'none' }
    else this.#handOff = { ...this.#handOff, kind: status === null ? 'lost' : 'taken' }
  }

  /** What `request`, a write of the page to the app, is once the app has handed a token over. */
  afterHandOff(request: SignInRequest): AfterHandOff {
    const before = this.#handOff
    if (before.kind === 'none') return { kind: 'first' }
    const { method, address } = before
    const done = `the app had already handed over a token of this sign-in, with ${method} ${address}`
    if (before.kind === 'lost') return { kind: 'refused', reason: `${done}, which got no answer` }
    const differs = this.#differsFrom(method, address, request)
    if (differs === null) return { kind: before.kind === 'taken' ? 'again' : 'waits' }
    const only = 'after that only the same request may leave again, with a token the service gave'
    return { kind: 'refused', reason: `${done}, and ${only}, but this one ${differs}` }
  }

  #differsFrom(method: string, address: string, request: SignInRequest): string | null {
    if (addressOf(request.url) !== address) return 'went to another address'
    if (request.method !== method) return 'had another method'
    const foreign = credentialHeaderLines(request).find(line => !this.signs(line))
    if (foreign) return `was signed with another credential header ("${foreign[0]}")`
    return this.handsOver(request) ? null : 'carried none'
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
