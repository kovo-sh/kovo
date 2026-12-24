/**
 * THE comparison of a sign-in check (`persona-auth-probe.ts`): whether the app's answer with the session differs from its
 * answer without one BECAUSE of the session. A page may answer every request differently (a timestamp in each script URL),
 * so a difference is evidence only when the app answers repeated signed-out requests the same way in the respect that
 * differs. Every check, `GET` or `POST`, is judged here.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { capturedBodyText, readCompleteBrokerBody } from '../transport/broker-captured-body.ts'
import type { CapturedResponseBody } from '../transport/broker-captured-body.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import { stableAuthDocument } from './session-liveness.ts'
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
