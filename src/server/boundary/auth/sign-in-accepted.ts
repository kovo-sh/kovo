/**
 * Whether whoever judges the account took the password or code Kovo typed, and what the app then did with the token
 * (`layer: boundary`). A sign-in service the page asks itself (the lab's Firebase, Clerk, Supabase) says yes to the page, with a
 * signed token of the account; what the app makes of that token is another matter. A form that is still there after such a yes
 * is therefore no refusal of the password. The yes stands in the answer to the very request that carried what Kovo typed last, or
 * nowhere: a token of a later answer may be a guest's, and a yes to the password is none to the code after it. It is read from the
 * wire alone, never from a word of the page.
 *
 * Diagnosis only: nothing here decides whether a request may leave or whether a sign-in counts.
 */
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { firebaseCallOf, firebaseTokensOf } from '../egress/lab-firebase-service.ts'
import { parseCompactJws } from '../transport/broker-wire-custody.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { carriedForms, jsonLeaves } from './issued-session-headers.ts'
import { answerShown, hiddenValues, requestOf } from './login-observation.ts'
import type { AcceptedSecret, SignInResponder } from './sign-in-seen.ts'
import { carriesTypedSecret, headerCarriedValues } from './sign-in-write-surface.ts'

/** The account a token names: the subject (RFC 7519 §4.1.2) of a signed one (RFC 7515), so of no public key of an app. */
function subjectOf(value: string): string | null {
  if ((parseCompactJws(value)?.signatureBytes ?? 0) === 0) return null
  const sub = decodeJwtClaims(value)?.sub
  return typeof sub === 'string' ? sub : null
}

/** The tokens an answer gives: Firebase's own by their fields, and of any other service the signed ones. */
function tokensIn({ method, url, responseBody }: CapturedExchange): string[] {
  const call = firebaseCallOf(method, new URL(url))
  if (call === 'password_sign_in' || call === 'renewal')
    return Object.values(firebaseTokensOf(responseBody ?? '')).flat()
  return jsonLeaves(responseBody).filter(value => subjectOf(value) !== null)
}

/** Kovo's own proxy answers too when nobody else did: such an answer is told as that. */
const hasStatus = ({ url, status }: CapturedExchange): boolean =>
  URL.canParse(url) && status !== undefined

/** What the page's scripts and windows ask; an image or a style that comes with the cookie says nothing of it. */
function asksApp({ resourceType }: CapturedExchange): boolean {
  switch (resourceType) {
    case undefined:
    case 'document':
    case 'xhr':
    case 'fetch':
      return true
    default:
      return false
  }
}

/**
 * What of the app's `answers` to the token says why there is no session. An app may ask for more with a token it has refused
 * already, so an error does before any other answer, and the one to a write before all: that is the hand-off.
 */
function decisive(answers: readonly CapturedExchange[]): CapturedExchange | null {
  const errors = answers.filter(({ status = 0 }) => status >= 400)
  return (
    errors.findLast(({ method }) => !isReplaySafeReadMethod(method)) ??
    errors.at(-1) ??
    answers.at(-1) ??
    null
  )
}

/** Who took the last of `secrets` and gave a token for it, and the app's answer to that token; null when nobody did. */
export async function acceptedSecret(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly account: string
  /** The passwords and codes among `typed`, in the order Kovo typed them. */
  readonly secrets: readonly string[]
  readonly typed: readonly string[]
  readonly hidden: readonly string[]
  readonly responderOf: (origin: string) => SignInResponder | null
  /** What the service at an origin is called, its several hosts being one; null for the origin of the sign-in page. */
  readonly serviceAt: (origin: string) => string | null
}): Promise<AcceptedSecret | null> {
  const { account, typed, hidden, responderOf, serviceAt } = input
  const secret = input.secrets.at(-1)
  if (secret === undefined) return null
  const asked = await Promise.all(
    input.exchanges.filter(hasStatus).map(async exchange => {
      const { origin } = new URL(exchange.url)
      const responder = responderOf(origin)
      return { exchange, service: serviceAt(origin), responder, request: await requestOf(exchange) }
    }),
  )
  // The last answer to it counts: an earlier one may have been to a password the page sent too soon.
  const at = asked.findLastIndex(({ request }) =>
    carriesTypedSecret(request, { typed: secret, account }),
  )
  const judge = asked[at]
  if (judge === undefined || (judge.exchange.status ?? 0) >= 400) return null
  const answersOf = (some: typeof asked): string[][] =>
    some
      .filter(({ service }) => service === judge.service)
      .map(({ exchange }) => tokensIn(exchange))
  // One it had given before is no answer to the secret.
  const before = new Set(answersOf(asked.slice(0, at)).flat())
  const given = tokensIn(judge.exchange).filter(token => !before.has(token))
  if (given.length === 0) return null
  // The app may get a newer one: a later answer with a token of the same account renewed the session. It is no part of the yes.
  const subjects = new Set(given.map(subjectOf).filter(subject => subject !== null))
  const renewed = answersOf(asked.slice(at + 1)).filter(some =>
    some.map(subjectOf).some(subject => subject !== null && subjects.has(subject)),
  )
  const tokens = new Set([...given, ...renewed.flat()])
  const hides = hiddenValues([...hidden, ...tokens], typed)
  const answers = asked
    .filter(
      ({ exchange, service, responder, request }) =>
        responder === 'app' &&
        // What the service itself answers to its token is not the app's word.
        (service === null || service !== judge.service) &&
        exchange !== judge.exchange &&
        asksApp(exchange) &&
        [...request.carried, ...headerCarriedValues(request)]
          .flatMap(carriedForms)
          .some(value => tokens.has(value)),
    )
    .map(({ exchange }) => exchange)
  const answer = decisive(answers)
  return {
    service: judge.service,
    answer: answer === null ? null : answerShown(answer, 'app', hides),
  }
}
