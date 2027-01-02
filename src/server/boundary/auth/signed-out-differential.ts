/**
 * THE comparison of a sign-in check (`persona-auth-probe.ts`): whether the app's answer with the session differs from its
 * answer without one BECAUSE of the session. A page may answer every request differently (a timestamp in each script URL),
 * so a difference is evidence only when the app answers repeated signed-out requests the same way in the respect that
 * differs. Every check, `GET` or `POST`, is judged here.
 *
 * An answer that differs from the signed-out one is no proof yet: an app may take any credential at all, so the same request
 * goes out with made-up ones too (`compareMadeUp`). That holds for a cookie the app issued itself as well, because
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

/** The answers a check got so far, each list in the order they came. */
export interface AnswersSeen {
  readonly account: readonly CheckAnswer[]
  readonly nobody: readonly [CheckAnswer, ...CheckAnswer[]]
}

export type SignedOutDifferential =
  | {
      readonly kind: 'differs'
      readonly by: 'status' | 'redirect' | 'body'
      readonly seen: AnswersSeen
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
      const control = await ask.signedOut()
      const between = differenceOf(signedOut, control)
      if (typeof between === 'object' && between.why === 'throttled') return between
      // A status that repeats is proof whatever its redirect carries (`/login?rid=<random>`).
      const repeats = between !== 'status' && (by === 'status' || between !== 'redirect')
      const seen: AnswersSeen = { account: [signedIn], nobody: [signedOut, control] }
      return repeats ? { kind: 'differs', by, seen } : { kind: 'varies' }
    }
    case 'body': {
      const second = await ask.signedIn()
      const again = differenceOf(second, signedOut)
      if (typeof again === 'object') return again
      if (again !== 'body') return { kind: 'varies' }
      const control = await ask.signedOut()
      const between = differenceOf(signedOut, control)
      if (typeof between === 'object') return between
      const seen: AnswersSeen = { account: [signedIn, second], nobody: [signedOut, control] }
      return between === 'none' ? { kind: 'differs', by, seen } : { kind: 'varies' }
    }
    default:
      return assertNever(by)
  }
}

/** How the app answered made-up credentials of the account's own form. */
export type MadeUpDifferential =
  /** The app told the account from them; `account`: every answer it gave the account. */
  | { readonly kind: 'differs'; readonly account: readonly CheckAnswer[] }
  /** The app answers them like the account, which it always answers the same: it does not check the credential. */
  | { readonly kind: 'same' }
  /** Nothing in the answers goes with the credential alone, so they prove nothing. */
  | { readonly kind: 'varies' }
  | Unreadable

/**
 * How many answers to the account and to made-up credentials the bodies must keep apart. Were the credential nothing to the
 * app, its pages would fall to either side by chance. Two servers that answer at random keep the two sides apart in 1 of 4,096
 * checks, and the worst mix found by simulation (three servers, one of them seldom) in about 1 of 1,800.
 */
const JUDGED = { account: 7, madeUp: 6 } as const
/** The most answers a check of one page takes: those, and the two that nobody gets. */
export const MOST_ANSWERS = JUDGED.account + JUDGED.madeUp + 2
/**
 * Who asks after the first made-up credential and the account's answer to it, until each has its number. Uneven on purpose:
 * servers that take strict turns never fall in with it.
 */
const TURNS = ['madeUp', 'madeUp', 'account', 'account', 'madeUp', 'account'] as const

/** Every answer equals the first one. */
const steady = ([first, ...rest]: readonly CheckAnswer[]): boolean =>
  first !== undefined && rest.every(answer => differenceOf(first, answer) === 'none')
const share = (some: readonly CheckAnswer[], others: readonly CheckAnswer[]): boolean =>
  some.some(answer => others.some(other => differenceOf(answer, other) === 'none'))

/**
 * What all answers of a check say of the app, by the first row that fits. A made-up credential is refused when its status or
 * redirect is another one than the account's, and is no server error: those come from a broken server too.
 *
 * | the account                              | made-up credentials                    | nobody               | so      |
 * | ---------------------------------------- | -------------------------------------- | -------------------- | ------- |
 * | another status or redirect than before   | any                                    | any                  | varies  |
 * | the same status before and after         | the first one is refused               | any                  | differs |
 * | always the same page                     | one gets that page                     | any                  | same    |
 * | changing pages                           | one gets one of them                   | any                  | varies  |
 * | one of its pages                         | any                                    | gets that page       | varies  |
 * | changing pages                           | changing pages                         | any                  | varies  |
 * | always the same page, 7 times            | 6 times other pages, whichever         | other pages          | differs |
 * | 7 times other pages, whichever           | always the same page, 6 times          | other pages          | differs |
 * | fewer answers than that                  | fewer answers than that                | other pages          | null: ask on |
 */
function judgeMadeUp(
  { account, nobody }: AnswersSeen,
  madeUp: readonly CheckAnswer[],
): 'differs' | 'same' | 'varies' | null {
  const [own] = account
  const [first] = madeUp
  if (own === undefined || first === undefined) return null
  const moved = (answer: CheckAnswer): boolean =>
    answer.status !== own.status || answer.redirectPath !== own.redirectPath
  if (account.some(moved)) return 'varies'
  if (moved(first) && first.status < 500) return 'differs'
  if (share(madeUp, account)) return steady(account) ? 'same' : 'varies'
  if (share(nobody, account)) return 'varies'
  if (!steady(account) && !steady(madeUp)) return 'varies'
  const enough = account.length >= JUDGED.account && madeUp.length >= JUDGED.madeUp
  return enough ? 'differs' : null
}

/** The first answer that cannot be compared; a body that was cut short matters only where bodies decide. */
function unreadableIn(answers: readonly CheckAnswer[], bodies: boolean): Unreadable | null {
  for (const answer of answers) {
    const read = differenceOf(answer, answer)
    if (typeof read === 'object' && (bodies || read.why === 'throttled')) return read
  }
  return null
}

/**
 * Whether the app tells the account from made-up ones. Each is the same read, with a value nobody was issued
 * (`made-up-credential.ts`), so it is no failed attempt on anybody's account. The account is asked again after the first one:
 * an app that limits attempts may refuse everybody from then on, with or without saying so. All answers together decide
 * (`judgeMadeUp`), those `seen` before included. A whole check gets at most 15 answers (a page that redirects takes two
 * requests for each): 7 to the account, 6 to made-up credentials and 2 to nobody. One the app refuses takes 5.
 */
export async function compareMadeUp(
  seen: AnswersSeen,
  ask: {
    readonly signedIn: () => Promise<CheckAnswer>
    readonly madeUp: () => Promise<CheckAnswer>
  },
): Promise<MadeUpDifferential> {
  const madeUp = [await ask.madeUp()]
  const limited = unreadableIn(madeUp, false)
  if (limited !== null) return limited
  const account = [...seen.account]
  // The app does not check it: nothing the account is answered now can change that.
  if (steady(account) && share(madeUp, account)) return { kind: 'same' }
  account.push(await ask.signedIn())
  for (let turn = 0; ; turn += 1) {
    const stopped = unreadableIn([...account, ...madeUp], false)
    if (stopped !== null) return stopped
    const judged = judgeMadeUp({ account, nobody: seen.nobody }, madeUp)
    if (judged === 'differs') return { kind: judged, account }
    if (judged !== null) return { kind: judged }
    const cut = unreadableIn([...account, ...madeUp], true)
    if (cut !== null) return cut
    if (TURNS[turn % TURNS.length] === 'madeUp') {
      if (madeUp.length < JUDGED.madeUp) madeUp.push(await ask.madeUp())
    } else if (account.length < JUDGED.account) account.push(await ask.signedIn())
  }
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
        `Inconclusive: the answers to ${method} ${page} change by themselves, so Kovo cannot tell whether the app checks the ` +
        'credential — test against a path that shows who is signed in, such as /api/me'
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
      const { by, seen } = compared
      const [signedOut] = seen.nobody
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
