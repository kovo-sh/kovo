/**
 * Rate limiting seen while signing in: a sign-in the app (or its identity provider) throttled says nothing about the
 * credentials, so every sign-in adapter reports it as the failure `rate_limited` with the wait the server asked for.
 * Read from the response status and standard headers only (RFC 6585 `429`, RFC 9110 `Retry-After`), never body wording:
 * a body that names no such header's wait is quoted for the reader, never parsed for one.
 */
import { declaredResetSec } from '../transport/rate-limit-headers.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import {
  appWords,
  hiddenValues,
  hideValues,
  shownAddress,
  type HiddenValues,
} from './login-observation.ts'
import type { SignInResponder } from './sign-in-seen.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import type { Throttled } from './sign-in-failure.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'

export interface RateLimitAnswer {
  readonly status: number
  /** Whole seconds the server asked to wait (never clamped); null when it named no wait. */
  readonly retryAfterSec: number | null
}

/** The rate limit one response states: a `429`, or any error answer that carries `Retry-After`; null otherwise. */
export function rateLimitAnswer(
  status: number,
  headers: Iterable<readonly [string, string | readonly string[]]>,
  nowMs: number,
): RateLimitAnswer | null {
  if (status < 400) return null
  const byName = Object.fromEntries(
    [...headers].map(([name, value]) => [
      name.toLowerCase(),
      typeof value === 'string' ? value : value.join(', '),
    ]),
  )
  if (status !== 429 && byName['retry-after'] === undefined) return null
  const wait = declaredResetSec(byName, nowMs)
  return { status, retryAfterSec: wait === null ? null : Math.ceil(wait) }
}

/**
 * What an answer that turns Kovo away (throttled or refused) says to its reader, on one line: the sentences of a JSON error body (its codes when it has none),
 * else the first line of a plain-text one. Null when it says nothing quotable (no body, or an HTML page).
 */
export function ownWords(body: string | undefined, hidden: HiddenValues): string | null {
  const text = body?.trim() ?? ''
  if (text === '' || text.startsWith('<')) return null
  if (!text.startsWith('{') && !text.startsWith('[')) {
    const said = hideValues(text.split('\n', 1)[0]!, hidden.everywhere, hidden.asWords)
    // It reaches a terminal: no control character of the app's does.
    // @syntactic-regex: wire-grammar Unicode General_Category Cc and White_Space — folded to one space
    return said.replace(/[\s\p{Cc}]+/gu, ' ').trim() || null
  }
  const { codes, message } = appWords(text, hidden)
  // Some apps write their sentence into `error`, where others have a code.
  const sentences = [...codes.filter(code => code.includes(' ')), ...(message ? [message] : [])]
  return sentences.join('; ') || codes.join(', ') || null
}

/**
 * The one operator-facing sentence for a throttled sign-in (`request`: method and `origin + pathname`; `body`: the
 * answer's). Without a declared wait it quotes the app, whose words may well name one.
 */
export function describeRateLimit(
  who: string,
  request: string,
  limit: RateLimitAnswer,
  body: string | undefined,
  hidden: HiddenValues,
): string {
  const words = limit.retryAfterSec === null ? ownWords(body, hidden) : null
  const wait =
    limit.retryAfterSec !== null
      ? ` and asked to wait ${limit.retryAfterSec} s`
      : words === null
        ? ''
        : ` and said "${words}"`
  return `${who} is rate limiting Kovo: it answered ${request} with HTTP ${limit.status}${wait}. The credentials were not judged.`
}

/** The failure of a throttled credential request of a non-browser sign-in, or null when it was not throttled. */
export function throttledResponse(
  res: Response,
  body: string,
  method: string,
  url: string,
  hidden: HiddenValues,
): Throttled | null {
  const limit = rateLimitAnswer(res.status, res.headers, Date.now())
  if (limit === null) return null
  const request = `${method} ${sanitizedOriginPath(url) ?? 'the sign-in URL'}`
  const message = describeRateLimit('The app', request, limit, body, hidden)
  return { kind: 'rate_limited', message, retryAfterSec: limit.retryAfterSec, observation: null }
}

export interface SignInRateLimit {
  readonly message: string
  readonly retryAfterSec: number | null
  /** The last request that carried a typed sign-in value was throttled, so the sign-in cannot have completed. */
  readonly stoppedSignIn: boolean
}

/**
 * The rate limit a browser sign-in ran into, from its captured exchanges: any throttled answer of the app's own origins
 * or a registered identity provider (`responderOf`), whichever step it hit. Of several, the longest wait counts: a
 * retry has to outlast every limiter.
 */
export function signInRateLimit(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly typed: readonly string[]
  readonly responderOf: (origin: string) => SignInResponder | null
  readonly secrets: readonly string[]
}): SignInRateLimit | null {
  const hidden = hiddenValues(input.secrets, input.typed)
  const nowMs = Date.now()
  const typed = new Set(input.typed.filter(value => value.length > 0))
  let longest: { readonly limit: RateLimitAnswer; readonly message: string } | null = null
  let stoppedSignIn = false
  for (const exchange of input.exchanges) {
    if (exchange.status === undefined || !URL.canParse(exchange.url)) continue
    const responder = input.responderOf(new URL(exchange.url).origin)
    if (responder === null) continue
    const limit = rateLimitAnswer(exchange.status, Object.entries(exchange.responseHeaders), nowMs)
    if (requestBodySlots(exchange).some(([, value]) => typed.has(value)))
      stoppedSignIn = limit !== null
    if (limit === null) continue
    if (longest !== null && (limit.retryAfterSec ?? -1) <= (longest.limit.retryAfterSec ?? -1))
      continue
    const who = responder === 'app' ? 'The app' : "The app's identity provider"
    const at = shownAddress(exchange.url, hidden.everywhere) ?? 'a sign-in request'
    const request = `${exchange.method} ${at}`
    longest = {
      limit,
      message: describeRateLimit(who, request, limit, exchange.responseBody, hidden),
    }
  }
  return longest === null
    ? null
    : { message: longest.message, retryAfterSec: longest.limit.retryAfterSec, stoppedSignIn }
}
