/**
 * What a sign-in browser may do once its page has asked the app's own sign-in service in the lab, Firebase's
 * (`layer: boundary`), for `form-login-write-guard.ts`. The service answers with tokens, known here by the fields that held
 * them (`firebaseTokensOf`). An app may swap one for a cookie of its own, or make the person there: that is one write to the
 * app, which carries a token as its `Authorization` or as a value of its query or body, never in its path. An app may do that
 * in two places of its code, so once the app took that write without an error the same one may leave again, to the same
 * address with the same method and with a token of this sign-in, the first or a renewed one.
 *
 * Other apps tell their server who signed in without a token, and wait for its answer. So a write that a script sends may carry
 * the user id of such a token (`sub`) in its place, as one whole value of its query or body. The id is no secret, so it opens
 * less: only the very same write leaves again. The email address opens nothing: Kovo typed it, and pages send it to many places.
 *
 * Each of the two may leave once, and neither uses up the other. A page that names its user in a side call and then hands over its
 * token signs in only because that side call does not take the place of the token.
 *
 * Nothing else of the page's writes, and a token goes nowhere but to the app and back to the service. Beside that, the lab's
 * Firestore: a page may read there at any time, and change data from the first token on until the sign-in is over.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { changeNotNow, userOf } from '../egress/lab-firestore-changes.ts'
import { askedAtFirestore, asksFirestore } from '../egress/lab-firestore-service.ts'
import { searchSecrets } from '../egress/secret-search.ts'
import {
  credentialHeaderLines,
  handsOverToken,
  isTokenLine,
  repeatsContent,
  signedWith,
  type SignInRequest,
} from './sign-in-write-surface.ts'

export const ACCOUNT_SERVICE_ASKED =
  "the app's own sign-in service had been asked, and after that only one write leaves with a token the service gave, as " +
  "its `Authorization` or as a value of its query or body, and one that a script sends with the account's user id in place " +
  'of the token, as a whole value of its query or body'
const TOKEN_LEAVES =
  "it carried a token of the app's own sign-in service, which only the app and that service get"
const UNREADABLE =
  'its address has a malformed percent escape, so nobody can tell whether it holds a token of the ' +
  "app's own sign-in service"

/** What a hand-off says who signed in with: a token, or without one the user id in it. */
type HandedOver = 'token' | 'user_id'

/** One of the two hand-offs. One that the app answered with an error is none: the next one is the first again. */
type HandOff =
  | { readonly kind: 'none' }
  | { readonly kind: 'under_way' | 'taken' | 'lost'; readonly request: SignInRequest }
const NO_HAND_OFFS: Readonly<Record<HandedOver, HandOff>> = {
  token: { kind: 'none' },
  user_id: { kind: 'none' },
}

/** What a write of the page is beside the hand-offs before it. */
export type AfterHandOff =
  /** No hand-off stands before it: the rules for the first one hold. */
  | { readonly kind: 'first' }
  /** The same hand-off once more, or the first one of the other kind; `waits`: the one before has no answer yet. */
  | { readonly kind: 'later' | 'waits' }
  | { readonly kind: 'refused'; readonly reason: string }

const addressOf = ({ origin, pathname }: URL): string => origin + pathname

export class AccountServiceTokens {
  /** Null until the password left for the service, and again after it answered with an error. */
  #given: ReadonlySet<string> | null = null
  #handOffs = NO_HAND_OFFS

  /** Whether the service may have signed the account in: it was asked, and gave no error. */
  get asked(): boolean {
    return this.#given !== null
  }

  /** Whether the app answered a hand-off without an error. */
  get taken(): boolean {
    return Object.values(this.#handOffs).some(({ kind }) => kind === 'taken')
  }

  given(): readonly string[] {
    return [...(this.#given ?? [])]
  }

  ask(): void {
    this.#given ??= new Set()
  }

  answered(status: number, tokens: readonly string[]): void {
    this.#given = status >= 400 ? null : new Set(tokens)
    this.#handOffs = NO_HAND_OFFS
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

  /** Who signed in, as the tokens say it. */
  #users(): string[] {
    return this.given().flatMap(token => userOf(token) ?? [])
  }

  /** An address as a reason may repeat it: without a part of its path that names who signed in. */
  #shown({ origin, pathname }: URL): string {
    const ids = this.#users().flatMap(user => [user, encodeURIComponent(user)])
    const hides = (part: string) => ids.some(id => part.includes(id))
    const parts = pathname.split('/').map(part => (hides(part) ? '[user id]' : part))
    return origin + parts.join('/')
  }

  /** What `request` hands over, or null when it is no hand-off. */
  #handedOverBy(request: SignInRequest): HandedOver | null {
    if (handsOverToken(request, this.given())) return 'token'
    const saysWho = this.#users().some(user => request.whole.has(user))
    return saysWho && request.target === 'subresource' ? 'user_id' : null
  }

  /** Whether `request` is a hand-off: it tells the app who this sign-in signed in. */
  handsOver(request: SignInRequest): boolean {
    return this.#handedOverBy(request) !== null
  }

  /** `request`, a hand-off, leaves now. One that the app took before stays taken. */
  handingOver(request: SignInRequest): void {
    const what = this.#handedOverBy(request)
    if (what !== null && this.#handOffs[what].kind === 'none')
      this.#handOffs = { ...this.#handOffs, [what]: { kind: 'under_way', request } }
  }

  /** What became of `request`, if it is a hand-off under way; `status`: null when it got no answer. */
  handedOver({ id }: SignInRequest, status: number | null): void {
    for (const what of ['token', 'user_id'] as const) {
      const one = this.#handOffs[what]
      if (one.kind !== 'under_way' || one.request.id !== id) continue
      const { request } = one
      const isRefused = status !== null && status >= 400
      const now: HandOff = isRefused
        ? { kind: 'none' }
        : { kind: status === null ? 'lost' : 'taken', request }
      this.#handOffs = { ...this.#handOffs, [what]: now }
    }
  }

  /** What `request`, a write of the page to the app, is once a hand-off has left. */
  afterHandOff(request: SignInRequest): AfterHandOff {
    const { token, user_id: userId } = this.#handOffs
    if (token.kind === 'none' && userId.kind === 'none') return { kind: 'first' }
    const what = this.#handedOverBy(request)
    // One that hands nothing over is told of the token's, when there is one.
    const beside = what ?? (token.kind === 'none' ? 'user_id' : 'token')
    const before = this.#handOffs[beside]
    if (before.kind === 'none') {
      const foreign = this.#foreignLine(request)
      if (foreign) return { kind: 'refused', reason: signedWith(foreign[0]) }
      const isUnderWay = token.kind === 'under_way' || userId.kind === 'under_way'
      return { kind: isUnderWay ? 'waits' : 'later' }
    }
    const { method, url } = before.request
    const at = `with ${method} ${this.#shown(url)}`
    const done =
      beside === 'token'
        ? `the app had already handed over a token of this sign-in, ${at}`
        : `the app had already been told the account's user id, ${at}`
    if (before.kind === 'lost') return { kind: 'refused', reason: `${done}, which got no answer` }
    const differs = this.#differsFrom(before.request, request, beside)
    if (differs === null) return { kind: before.kind === 'taken' ? 'later' : 'waits' }
    const only =
      beside === 'token'
        ? 'after that only the same request may leave again, with a token the service gave' +
          (userId.kind === 'none' ? ", or one with the account's user id in its place" : '')
        : 'after that only the very same request may leave again' +
          (token.kind === 'none' ? ', or one with a token the service gave' : '')
    return { kind: 'refused', reason: `${done}, and ${only}, but this one ${differs}` }
  }

  #foreignLine(request: SignInRequest): readonly [string, string] | undefined {
    return credentialHeaderLines(request).find(line => !this.signs(line))
  }

  #differsFrom(before: SignInRequest, request: SignInRequest, beside: HandedOver): string | null {
    if (addressOf(request.url) !== addressOf(before.url)) return 'went to another address'
    if (request.method !== before.method) return 'had another method'
    const foreign = this.#foreignLine(request)
    if (foreign) return `was signed with another credential header ("${foreign[0]}")`
    // A token is another one after each renewal. The id is the same in everything the page says of its user.
    if (beside === 'token') return this.handsOver(request) ? null : 'carried none'
    if (request.target !== before.target) return 'was sent by no script of the page'
    return repeatsContent(request, before) ? null : 'had another query, body or header'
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
