/**
 * Whether whoever judges the account took the password or code Kovo typed, and what the app then did with the token
 * (`layer: boundary`). A sign-in service the page asks itself (the lab's Firebase, Clerk, Supabase) says yes to the page, with a
 * signed token of the account; what the app makes of that token is another matter. A form that is still there after such a yes
 * is therefore no refusal of the password. One rule for all of them, from the wire alone: no name of a service, and no word of
 * the page.
 *
 * Diagnosis only: nothing here decides whether a request may leave or whether a sign-in counts.
 */
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import { parseCompactJws } from '../transport/broker-wire-custody.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { carriedForms, jsonLeaves } from './issued-session-headers.ts'
import { answerShown, hiddenValues, requestOf } from './login-observation.ts'
import type { AcceptedSecret, SignInResponder } from './sign-in-seen.ts'
import { carriesTypedSecret, headerCarriedValues } from './sign-in-write-surface.ts'

/** A token that names an account: a signed one (RFC 7515) with a subject (RFC 7519 §4.1.2), so no public key of an app. */
const namesSubject = (value: string): boolean =>
  (parseCompactJws(value)?.signatureBytes ?? 0) > 0 &&
  typeof decodeJwtClaims(value)?.sub === 'string'

const tokensIn = ({ responseBody }: CapturedExchange): string[] =>
  jsonLeaves(responseBody).filter(namesSubject)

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

/** Who took one of `secrets` and gave a token for it, and the app's answer to that token; null when nobody did. */
export async function acceptedSecret(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly account: string
  /** The passwords and codes among `typed`. */
  readonly secrets: readonly string[]
  readonly typed: readonly string[]
  readonly hidden: readonly string[]
  readonly responderOf: (origin: string) => SignInResponder | null
  /** What the service at an origin is called, its several hosts being one; null for the origin of the sign-in page. */
  readonly serviceAt: (origin: string) => string | null
}): Promise<AcceptedSecret | null> {
  const { account, secrets, typed, hidden, responderOf, serviceAt } = input
  const asked = await Promise.all(
    input.exchanges.filter(hasStatus).map(async exchange => {
      const { origin } = new URL(exchange.url)
      const responder = responderOf(origin)
      return { exchange, service: serviceAt(origin), responder, request: await requestOf(exchange) }
    }),
  )
  // The last answer to it counts: an earlier one may have been to a password the page sent too soon.
  const at = asked.findLastIndex(({ request }) =>
    secrets.some(secret => carriesTypedSecret(request, { typed: secret, account })),
  )
  const judge = asked[at]
  if (judge === undefined || (judge.exchange.status ?? 0) >= 400) return null
  const tokensOf = (some: typeof asked): string[] =>
    some
      .filter(({ service }) => service === judge.service)
      .flatMap(({ exchange }) => tokensIn(exchange))
  // One it had given before is no answer to the secret. A newer one it gives later, as a renewal does, is of the same account.
  const before = new Set(tokensOf(asked.slice(0, at)))
  const tokens = new Set(tokensOf(asked.slice(at)).filter(token => !before.has(token)))
  if (tokens.size === 0) return null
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
    .map(({ exchange }) => answerShown(exchange, 'app', hides))
  // An app may ask for more with a token it has refused already: its refusal says why there is no session.
  const answer = answers.findLast(({ status }) => status >= 400) ?? answers.at(-1) ?? null
  return { service: judge.service, answer }
}
