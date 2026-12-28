/**
 * THE comparison of a sign-in check (`persona-auth-probe.ts`): whether the app's answer with the session differs from its
 * answer without one BECAUSE of the session. A page may answer every request differently (a timestamp in each script URL),
 * so a difference is evidence only when the app answers repeated signed-out requests the same way in the respect that
 * differs. Every check, `GET` or `POST`, is judged here.
 *
 * An answer that differs from the signed-out one is no proof yet: an app may take any credential at all, so the same request
 * goes out once more with a made-up one (`compareMadeUp`). That holds for a cookie the app issued itself as well, because
 * issuing one is not checking it: a stand-in in a lab may sign anybody in and take every cookie for its administrator.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  capturedBodyText,
  type CapturedResponseBody,
  readCompleteBrokerBody,
} from '../transport/broker-response-custody.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import { stableAuthDocument } from './stable-auth-document.ts'
import { NOTHING_TYPED } from './login-observation.ts'
import { describeRateLimit, rateLimitAnswer } from './sign-in-rate-limit.ts'
import type { RateLimitAnswer } from './sign-in-rate-limit.ts'

/** One answer to the check request, after the one redirect the check may follow. */
export interface CheckAnswer {
  readonly status: number
  /** The same-origin path the request was redirected to; null when it was not. */
  readonly redirectPath: string | null
  readonly body: CapturedResponseBody
  /** The app rate limited the request, so the answer says nothing about the session; null when it did not. */
  readonly throttled: RateLimitAnswer | null
}

/** The broker's exchange as one side of the comparison. */
export const checkAnswer = (
  res: BrokerExchangeResult,
  redirectPath: string | null,
): CheckAnswer => ({
  ...{ status: res.status, redirectPath, body: readCompleteBrokerBody(res) },
  throttled: rateLimitAnswer(res.status, Object.entries(res.respHeaders), Date.now()),
})

/** An answer that cannot be compared: its body was cut short, or the app rate limited the request (`said`: its body). */
type Unreadable =
  | { readonly kind: 'unreadable'; readonly why: 'truncated' }
  | {
      readonly kind: 'unreadable'
      readonly why: 'throttled'
      readonly limit: RateLimitAnswer
      readonly said: string
    }

export type SignedOutDifferential =
  | {
      readonly kind: 'differs'
      readonly by: 'status' | 'redirect' | 'body'
      readonly signedOut: CheckAnswer
    }
  | { readonly kind: 'same' }
  /** Repeated requests are answered differently whoever asks: the difference proves no session. */
  | { readonly kind: 'varies' }
  | Unreadable

type Difference = 'none' | 'status' | 'redirect' | 'body' | Unreadable

function differenceOf(a: CheckAnswer, b: CheckAnswer): Difference {
  for (const { throttled: limit, body } of [a, b])
    if (limit !== null)
      return { kind: 'unreadable', why: 'throttled', limit, said: capturedBodyText(body) }
  if (a.status !== b.status) return 'status'
  if (a.redirectPath !== b.redirectPath) return 'redirect'
  if (a.body.kind === 'truncated' || b.body.kind === 'truncated')
    return { kind: 'unreadable', why: 'truncated' }
  return stableAuthDocument(a.body.text, 'diff') === stableAuthDocument(b.body.text, 'diff')
    ? 'none'
    : 'body'
}

/**
 * Compare `signedIn` with the app's signed-out answers. A different status must come back on a second signed-out
 * request, a different redirect with its status; the rest of those answers may vary (a request id in a `401` or in a login
 * redirect's query). A different body must differ from two equal signed-out ones with the session asked again BETWEEN
 * them: a clock that ticked once cannot pass for a session.
 */
export async function compareSignedOut(
  signedIn: CheckAnswer,
  ask: {
    readonly signedIn: () => Promise<CheckAnswer>
    readonly signedOut: () => Promise<CheckAnswer>
  },
): Promise<SignedOutDifferential> {
  const signedOut = await ask.signedOut()
  const by = differenceOf(signedIn, signedOut)
  if (typeof by === 'object') return by
  switch (by) {
    case 'none':
      return { kind: 'same' }
    case 'status':
    case 'redirect': {
      const between = differenceOf(signedOut, await ask.signedOut())
      if (typeof between === 'object' && between.why === 'throttled') return between
      // A status that repeats is proof whatever its redirect carries (`/login?rid=<random>`).
      const repeats = between !== 'status' && (by === 'status' || between !== 'redirect')
      return repeats ? { kind: 'differs', by, signedOut } : { kind: 'varies' }
    }
    case 'body': {
      const again = differenceOf(await ask.signedIn(), signedOut)
      if (typeof again === 'object') return again
      if (again !== 'body') return { kind: 'varies' }
      const between = differenceOf(signedOut, await ask.signedOut())
      if (typeof between === 'object') return between
      return between === 'none' ? { kind: 'differs', by, signedOut } : { kind: 'varies' }
    }
    default:
      return assertNever(by)
  }
}

/** How the app answered a made-up credential of the account's own form. */
export type MadeUpDifferential =
  | { readonly kind: 'differs' }
  /** The app answers it like the account: it does not check the credential, so the account proves nobody. */
  | { readonly kind: 'same' }
  /** The account's own answers change, and no steady answer to nobody stands against them: the difference proves nothing. */
  | { readonly kind: 'varies' }
  | Unreadable

/**
 * Whether the app tells the account from a made-up one. That request is the same read, with a value nobody was issued
 * (`made-up-credential.ts`), so it is no failed attempt on anybody's account. The account is asked again after it: an app
 * that limits attempts may refuse everybody from then on, with or without saying so. A made-up credential the app refuses by
 * status or redirect, or takes for nobody (the signed-out answer), settles it. When only the bodies differ, one more read
 * does, because a page that changes by itself differs from the made-up one's too:
 * - the account's two answers are equal: it is asked a third time, right after the second, since a page that alternates
 *   (two servers in turn) is equal only at every other request;
 * - they are not: another made-up credential must get the first one's answer, and the account's answer BETWEEN the two must
 *   not be that one. An app that takes any credential shows its changing page to both, so theirs differ as well.
 */
export async function compareMadeUp(
  signedIn: CheckAnswer,
  signedOut: CheckAnswer,
  ask: {
    readonly signedIn: () => Promise<CheckAnswer>
    readonly madeUp: () => Promise<CheckAnswer>
  },
): Promise<MadeUpDifferential> {
  const madeUp = await ask.madeUp()
  const by = differenceOf(signedIn, madeUp)
  if (typeof by === 'object') return by
  if (by === 'none') return { kind: 'same' }
  const between = await ask.signedIn()
  const again = differenceOf(signedIn, between)
  if (typeof again === 'object' && again.why === 'throttled') return again
  if (again === 'status' || again === 'redirect') return { kind: 'varies' }
  if (by !== 'body' || differenceOf(signedOut, madeUp) === 'none') return { kind: 'differs' }
  const steady =
    again === 'none'
      ? differenceOf(between, await ask.signedIn())
      : differenceOf(madeUp, await ask.madeUp())
  if (typeof steady === 'object') return steady
  const told = steady === 'none' && differenceOf(between, madeUp) === 'body'
  return { kind: told ? 'differs' : 'varies' }
}

/** What the made-up credential showed, as the check's hint; null when the app told it from the account. */
export function describeMadeUp(
  compared: MadeUpDifferential,
  method: string,
  page: string,
): string | null {
  switch (compared.kind) {
    case 'differs':
      return null
    case 'same':
      return `Inconclusive: the app gave a made-up credential the same answer to ${method} ${page}, so it does not check it there`
    case 'varies':
      return (
        `Inconclusive: ${method} ${page} does not answer the account the same each time, so Kovo cannot tell whether the app ` +
        'checks the credential — test against a path that shows who is signed in, such as /api/me'
      )
    case 'unreadable':
      return compared.why === 'truncated'
        ? 'Inconclusive: the answer to a made-up credential was truncated'
        : describeRateLimit(
            'The app',
            `the ${method} ${page} that compares a made-up credential`,
            compared.limit,
            compared.said,
            NOTHING_TYPED,
          )
    default:
      return assertNever(compared)
  }
}

/** What the comparison showed, as the check's hint. */
export function describeDifferential(
  compared: SignedOutDifferential,
  check: {
    readonly method: string
    readonly app: URL
    readonly initialPath: string
    readonly effectivePath: string
    readonly status: number
    readonly mediaType: string | null
    /** The check used a sign-in's session, not a stored credential. */
    readonly signedInHere: boolean
    readonly scrub: (text: string) => string
  },
): string {
  const { method, status, mediaType } = check
  const asked = `${method} ${check.effectivePath}`
  const elsewhere = 'test against a protected path such as /api/me or /dashboard'
  switch (compared.kind) {
    case 'same':
      return (
        `Inconclusive: authenticated and anonymous ${asked} returned identical HTTP ${status} ` +
        `(${mediaType || 'response'}) — ${elsewhere}`
      )
    case 'varies':
      return `Inconclusive: ${asked} answers every request differently, signed in or not — ${elsewhere}`
    case 'unreadable':
      return compared.why === 'truncated'
        ? 'Inconclusive: the anonymous response body was truncated'
        : describeRateLimit(
            'The app',
            `the signed-out ${method} ${check.app.origin}${check.effectivePath}`,
            compared.limit,
            compared.said,
            NOTHING_TYPED,
          )
    case 'differs': {
      const { by, signedOut } = compared
      switch (by) {
        case 'status':
          return `diff vs anonymous (HTTP ${signedOut.status})`
        case 'redirect':
          return signedOut.redirectPath
            ? `diff vs anonymous (redirect -> ${check.scrub(signedOut.redirectPath)})`
            : `diff vs anonymous (HTTP ${signedOut.status} on ${check.initialPath})`
        case 'body':
          return check.signedInHere
            ? 'signed-in (differs from anonymous)'
            : `Authenticated ${method} differs from anonymous (${mediaType || 'ok'})`
        default:
          return assertNever(by)
      }
    }
    default:
      return assertNever(compared)
  }
}
