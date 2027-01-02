/**
 * What a sign-in browser may do once its page has asked the app's own sign-in service in the lab, Firebase's
 * (`layer: boundary`), for `form-login-write-guard.ts`. The service answers with tokens, known here by the fields that held
 * them (`firebaseTokensOf`). An app may swap one for a cookie of its own, or make the person there: that is one write to the
 * app, which carries an ID token as its `Authorization` or as a value of its query or body, never in its path. An app may do that
 * in two places of its code, so once the app took that write without an error the same one may leave again, to the same
 * address with the same method and with an ID token of this sign-in, the first or a renewed one.
 *
 * Other apps tell their server who signed in without a token, and wait for its answer. So a write that a script sends may say who
 * that is, in full: the user id of such a token (`sub`) and the account's address, as two whole values of its query or body. One of
 * the two alone opens nothing: an id may be as short as `1`, and pages send the address to many places. When the id is the address,
 * there is only one value, and this way is closed. The two are no secret, so they open less: only the very same write leaves again.
 *
 * Each of the two may leave once, and neither uses up the other. A page that names its user in a side call and then hands over its
 * token signs in only because that side call does not take the place of the token. The token never waits for such a call.
 *
 * Both are the app's page's own (`SignInRequest.sentBy`). Whoever sends the ID token has it already, so nothing is searched for beside
 * it: an app may post the library's whole user object, with the refresh token in it. Without the ID token what Kovo typed may stand
 * nowhere in the request, and a token of the service nowhere but in its cookies: the browser adds those to every request to the app, reads
 * too, so they are not what the page chose for this one. Neither a token in a cookie nor the refresh token alone is a hand-off.
 *
 * Nothing else of the page's writes, and a token goes nowhere but to the app and back to the service. Beside that, the lab's
 * Firestore: a page may read there at any time, and change data from the first token on until the sign-in is over.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { toLosslessHeaderList } from '../../core/http/header-planes.ts'
import type { FirebaseTokens } from '../egress/lab-firebase-service.ts'
import { changeNotNow, userOf } from '../egress/lab-firestore-changes.ts'
import { askedAtFirestore, asksFirestore } from '../egress/lab-firestore-service.ts'
import { searchSecrets, type SecretSearch, type SoughtSecret } from '../egress/secret-search.ts'
import { comparableAddress } from './account-address.ts'
import type { SignInStepIntent } from './sign-in-step.ts'
import {
  credentialHeaderLines,
  handsOverToken,
  isSameRequest,
  isTokenLine,
  signedWith,
  type SignInRequest,
} from './sign-in-write-surface.ts'

export const ACCOUNT_SERVICE_ASKED =
  "the app's own sign-in service had been asked, and after that only one write leaves with a token the service gave, as " +
  "its `Authorization` or as a value of its query or body, and one that a script sends with the account's user id and its " +
  'email address in place of the token, as two whole values of its query or body'
export const NOT_BY_ITS_PAGE = 'nothing shows that the sign-in page itself sent it'
const TOKEN_LEAVES =
  "it carried a token of the app's own sign-in service, which only the app and that service get"
const UNREADABLE = 'its address has a malformed percent escape, so nobody can tell whether it holds'
const NOT_SHOWN = 'the browser does not show its body, so nobody can tell whether it holds'

/** What a hand-off says who signed in with: an ID token, or without one the account's user id and address. */
type HandedOver = 'token' | 'user'

/** One of the two hand-offs. One that the app answered with an error is none: the next one is the first again. */
type HandOff =
  | { readonly kind: 'none' }
  | { readonly kind: 'under_way' | 'taken' | 'lost'; readonly request: SignInRequest }
const NO_HAND_OFFS: Readonly<Record<HandedOver, HandOff>> = {
  token: { kind: 'none' },
  user: { kind: 'none' },
}

/** What a write of the page is once the service was asked, before any hand-off. */
export type AsHandOff =
  | { readonly kind: HandedOver }
  | { readonly kind: 'refused'; readonly reason: string }

/** What a write of the page is beside the hand-offs before it. */
export type AfterHandOff =
  /** No hand-off stands before it: the rules for the first one hold. */
  | { readonly kind: 'first' }
  /** The same hand-off once more, after the one before was answered, or the first one of the other kind. */
  | { readonly kind: 'again' | 'other'; readonly what: HandedOver }
  | { readonly kind: 'refused'; readonly reason: string }

const addressOf = ({ origin, pathname }: URL): string => origin + pathname

/** Whether one of `secrets` stands anywhere in `request`: its address, a header or its body. */
function secretsIn(
  { url, headers, carried, body }: SignInRequest,
  secrets: readonly SoughtSecret[],
): SecretSearch | 'not_shown' {
  // A header may stand twice, and a map keeps one of the two. `carried` has the text of the body as UTF-8 and what it says.
  const texts = [...headers.map(([, value]) => value), ...carried]
  if (body.kind === 'bytes') texts.push(body.bytes.toString('latin1'))
  const found = searchSecrets(url.href, new Map(headers), { kind: 'texts', texts }, secrets)
  return found === 'clean' && body.kind === 'opaque_stream' ? 'not_shown' : found
}

export class AccountServiceTokens {
  /** Null until the password left for the service, and again after it answered with an error. */
  #given: FirebaseTokens | null = null
  #handOffs = NO_HAND_OFFS
  /** The address of the account whose password left for the service. */
  #address = ''
  /** The passwords and one-time codes that Kovo typed in this sign-in. */
  #typed: readonly SoughtSecret[] = []

  /** Whether the service may have signed the account in: it was asked, and gave no error. */
  get asked(): boolean {
    return this.#given !== null
  }

  /** Whether the app answered a hand-off without an error. */
  get taken(): boolean {
    return Object.values(this.#handOffs).some(({ kind }) => kind === 'taken')
  }

  given(): readonly string[] {
    return this.#given === null ? [] : [...this.#given.idTokens, ...this.#given.refreshTokens]
  }

  /** A step begins in which Kovo types what `intent` says. */
  typing(intent: SignInStepIntent): void {
    if (intent.kind === 'secret') this.#typed = [...this.#typed, intent.typed]
    if (intent.kind === 'mfa') this.#typed = [...this.#typed, { wholeValue: intent.typed }]
  }

  /** The password of the account at `address` leaves for the service. */
  ask(address: string): void {
    this.#given ??= { idTokens: [], refreshTokens: [] }
    this.#address = address
  }

  /** `tokens`: null when the service answered with an error. */
  answered(tokens: FirebaseTokens | null): void {
    this.#given = tokens
    this.#handOffs = NO_HAND_OFFS
  }

  /** A renewal gave more of them; the ones before stay tokens. */
  renewed({ idTokens, refreshTokens }: FirebaseTokens): void {
    const more = (before: readonly string[] = [], given: readonly string[]) => [
      ...new Set([...before, ...given]),
    ]
    this.#given = {
      idTokens: more(this.#given?.idTokens, idTokens),
      refreshTokens: more(this.#given?.refreshTokens, refreshTokens),
    }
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

  #idTokens(): readonly string[] {
    return this.#given?.idTokens ?? []
  }

  /** Who signed in, as the ID tokens say it. */
  #users(): string[] {
    return this.#idTokens().flatMap(token => userOf(token) ?? [])
  }

  /** An address as a reason may repeat it: without its path when that names who signed in. */
  #shown(url: URL): string {
    const who = [...this.#users(), this.#address].map(wholeValue => ({ wholeValue }))
    const found = searchSecrets(addressOf(url), new Map(), { kind: 'none' }, who)
    return found === 'clean' ? addressOf(url) : url.origin
  }

  /** Whether `request` says in full who signed in: the user id and the account's address, each as one whole value. */
  #saysWho({ whole }: SignInRequest): boolean {
    const address = comparableAddress(this.#address)
    return (
      [...whole].some(value => comparableAddress(value) === address) &&
      this.#users().some(user => comparableAddress(user) !== address && whole.has(user))
    )
  }

  /** What `request` hands over, or null when it is no hand-off. */
  #handedOverBy(request: SignInRequest): HandedOver | null {
    if (handsOverToken(request, this.#idTokens())) return 'token'
    return request.target === 'subresource' && this.#saysWho(request) ? 'user' : null
  }

  /** Why `request`, a hand-off of `what`, may not leave whenever it comes, or null. */
  #heldBack(request: SignInRequest, what: HandedOver): string | null {
    const foreign = this.#foreignLine(request)
    if (foreign) return signedWith(foreign[0])
    if (request.sentBy !== 'app_page') return NOT_BY_ITS_PAGE
    if (what === 'token') return null
    const them = 'the password or a one-time code that Kovo had typed, or a token of the account'
    const headers = toLosslessHeaderList(request.headers.filter(([name]) => name !== 'cookie'))
    const beside = secretsIn({ ...request, headers }, [...this.#typed, ...this.given()])
    // The browser adds the app's cookies to every request there: a token in them is no news to the app, and what Kovo typed is.
    const found = beside === 'clean' ? secretsIn(request, this.#typed) : beside
    switch (found) {
      case 'clean':
        return null
      case 'secret':
        return `beside who signed in, it carried ${them}`
      case 'undecodable':
        return `${UNREADABLE} ${them}`
      case 'not_shown':
        return `${NOT_SHOWN} ${them}`
      default:
        return assertNever(found, 'SecretSearch')
    }
  }

  /** What `request`, a write of the page to the app, hands over, or why it stays. */
  asHandOff(request: SignInRequest): AsHandOff {
    const what = this.#handedOverBy(request)
    if (what === null) return { kind: 'refused', reason: ACCOUNT_SERVICE_ASKED }
    const reason = this.#heldBack(request, what)
    return reason === null ? { kind: what } : { kind: 'refused', reason }
  }

  /** `request`, a hand-off, leaves now. One that the app took before stays taken. */
  handingOver(request: SignInRequest): void {
    const what = this.#handedOverBy(request)
    if (what !== null && this.#handOffs[what].kind === 'none')
      this.#handOffs = { ...this.#handOffs, [what]: { kind: 'under_way', request } }
  }

  /** What became of `request`, if it is a hand-off under way; `status`: null when the app gave it no answer. */
  handedOver({ id }: SignInRequest, status: number | null): void {
    for (const what of ['token', 'user'] as const) {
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
    const { token, user } = this.#handOffs
    if (token.kind === 'none' && user.kind === 'none') return { kind: 'first' }
    const what = this.#handedOverBy(request)
    // One that hands nothing over is told of the token's, when there is one.
    const beside = what ?? (token.kind === 'none' ? 'user' : 'token')
    const before = this.#handOffs[beside]
    if (before.kind === 'none') {
      const reason = this.#heldBack(request, beside)
      return reason === null ? { kind: 'other', what: beside } : { kind: 'refused', reason }
    }
    const { method, url } = before.request
    const at = `with ${method} ${this.#shown(url)}`
    const done =
      beside === 'token'
        ? `the app had already handed over a token of this sign-in, ${at}`
        : `the app had already been told the account's user id, ${at}`
    if (before.kind === 'lost') return { kind: 'refused', reason: `${done}, which got no answer` }
    const differs = this.#differsFrom(before.request, request, beside)
    if (differs === null) {
      const reason = this.#heldBack(request, beside)
      return reason === null ? { kind: 'again', what: beside } : { kind: 'refused', reason }
    }
    const only =
      beside === 'token'
        ? 'after that only the same request may leave again, with a token the service gave' +
          (user.kind === 'none'
            ? ", or one with the account's user id and address in its place"
            : '')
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
    if (beside === 'token') return this.#handedOverBy(request) === 'token' ? null : 'carried none'
    if (request.target !== before.target) return 'was sent by no script of the page'
    return isSameRequest(request, before) ? null : 'had another query, body or header'
  }

  /** Whether a credential header is that same session, and so no other authority. */
  signs(line: readonly [string, string]): boolean {
    return isTokenLine(line, this.given())
  }

  /** Why `request` may go to no outside host: a token stands in it, or may. The lab's stand-ins are searched the same way. */
  leakIn(request: SignInRequest): string | null {
    const found = secretsIn(request, this.given())
    switch (found) {
      case 'clean':
      // Which outside host may get a body at all is judged elsewhere (`auth-origin-policy.ts`).
      case 'not_shown':
        return null
      case 'secret':
        return TOKEN_LEAVES
      case 'undecodable':
        return `${UNREADABLE} a token of the app's own sign-in service`
      default:
        return assertNever(found, 'SecretSearch')
    }
  }
}
