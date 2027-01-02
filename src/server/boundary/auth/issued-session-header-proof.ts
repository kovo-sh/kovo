/**
 * Behavioral proof that a sign-in-issued request header is a session credential, never a tenant or project selector the
 * sign-in happened to return. `issued-session-headers.ts` only nominates candidates by value flow; each origin then
 * answers for itself, on safe `GET`s the signed-in page sent, by status alone (one exception, below):
 *   1. private: the candidates alone are answered `2xx` and nothing at all is refused as signed out (`401` or a login
 *      redirect, never a `403`). When the cookie jar alone is answered `2xx` too, the cookies are the session;
 *   2. minted: a credential's value changes from one sign-in to the next. A value that repeats is a selector or a static
 *      key and is never admitted, except in `Authorization` (RFC 9110 §11.6.2), the one field that is a credential by
 *      definition; the session is then stored only when no other persona holds the same value
 *      (`assertPersonalCredentials`). Only a second sign-in, or a stored session that knows the header, can tell;
 *   3. necessary: headers are left out one by one, a repeated `Authorization` before any minted header, and stay out
 *      while the answer is `2xx`; a credential is one whose absence is then refused;
 *   4. verified: a made-up value in its place is refused, so the app checks the value and not just its presence;
 *   5. bound: several credentials are one session only if each one's earlier value is refused among the later others;
 *   6. alive: a closing replay of exactly what is kept is `2xx`, and the same without the credentials is refused.
 * The other required headers that repeated are companions: reported by a proven session alone, sent beside it, redacted
 * like every issued value. A static key the app requires beside the session token answers exactly like a selector, so it
 * is one too. A throttled replay stops the proof at once: nothing was learned, and the typed error carries the wait. A
 * witness that decides nothing hands over to the next one.
 *
 * Statuses cannot tell a per-session anti-forgery token beside a cookie session from a session header beside a harmless
 * cookie when no `GET` is private: both are minted on every sign-in. The `GET` that gave the page the value can. When
 * its answer gives the same value again to the cookies alone, and to neither a signed-out request nor made-up cookies,
 * whoever holds the cookies holds the header too, so the cookies are the session (`cookiesGiveHeaders`). Only those
 * answers are read, and only for whether they repeat a value the page already had.
 */
import { randomInt, randomUUID } from 'node:crypto'
import { credentialRemainder } from '../../core/http/auth-credentials.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  authSinkPathKind,
  isAuthRedirectTarget,
  isHttp2xxStatus,
} from '../../core/http/next-flight.ts'
import type { LoginRequestPurpose } from '../../observability/run-timeline-tracer.ts'
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import { readAnswer, type CredentialUnanswered } from './credential-unanswered.ts'
import type { Throttled } from './sign-in-failure.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { headersGivenBy, type SessionHeaderCandidates } from './issued-session-headers.ts'
import { type CredentialTargetScope, type PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'
import { hiddenValues } from './login-observation.ts'
import { describeRateLimit, rateLimitAnswer } from './sign-in-rate-limit.ts'

export type UnprovenReason =
  /** Every header the app insists on repeated its value on the second sign-in. */
  | 'repeated_value'
  /** Several headers changed, but the app accepts one sign-in's value among another's. */
  | 'independent_parts'
  /** The app accepts a made-up value. */
  | 'not_verified'
  /** No replayed `GET` was answered with the headers alone and refused without them. */
  | 'no_private_witness'
  /** The headers stopped working while they were being proven (a token that rotates on use). */
  | 'unstable'
  | 'replay_failed'
  /** The second sign-in did not complete (a CAPTCHA, a lockout, a one-time link), so there is nothing to compare. */
  | 'second_sign_in_failed'
  /** Another persona's session holds the same value: a key of the whole organization, not this account's session. */
  | 'shared_across_personas'

/** What the app's answers say about the cookies of a sign-in that was also issued candidate headers. */
export type CookieEvidence =
  /** They are a session. */
  | 'stand'
  /** No replay told them from the headers: only a second sign-in can. */
  | 'undecided'
  /** The headers open a page the cookies do not, or a replay that would tell failed: never a session by themselves. */
  | 'contested'

declare const sessionHeaderBrand: unique symbol

/** A header that may be a credential: built only from {@link classify}, which compared it with an earlier sign-in. */
export interface SessionHeader {
  readonly name: string
  readonly value: string
  readonly basis: 'minted_per_sign_in' | 'authorization_field'
  readonly [sessionHeaderBrand]: true
}

export type SessionHeaderProof =
  | {
      readonly kind: 'proven'
      readonly credential: readonly [SessionHeader, ...SessionHeader[]]
      /** A required header repeating the account's own sign-in identifier that the app verifies. */
      readonly identifier: ReadonlyMap<string, string>
      /** Required headers that repeated (a tenant selector): never owned by the vault, redacted all the same. */
      readonly companions: ReadonlyMap<string, string>
    }
  | { readonly kind: 'cookie_session' }
  /** A required header no earlier sign-in says anything about: it opened a page, so the cookies stand or are contested. */
  | {
      readonly kind: 'needs_second_sign_in'
      readonly cookies: Exclude<CookieEvidence, 'undecided'>
    }
  | {
      readonly kind: 'unproven'
      readonly reason: UnprovenReason
      readonly cookies: Exclude<CookieEvidence, 'stand'>
    }

/** What one sign-in was issued, in memory only: the first half of a pair. */
export interface SignInGeneration {
  /** Candidate header name to value, per origin. */
  readonly byOrigin: ReadonlyMap<string, ReadonlyMap<string, string>>
  /** RFC 6238 time step of the code this sign-in submitted; null when it submitted none from a seed. */
  readonly usedTotpStep: number | null
  /** What this sign-in's own replays said about its cookies. */
  readonly cookies: CookieEvidence
}

/** The earlier values a sign-in's headers are compared with; every name is lower-case. */
export type HeaderComparison =
  /** The sign-in right before this one: it says something about every header. */
  | { readonly kind: 'pair'; readonly values: ReadonlyMap<string, string> }
  /** The stored session: it knows only the headers it qualified and the companions it recorded. */
  | {
      readonly kind: 'held'
      readonly values: ReadonlyMap<string, string>
      readonly companions: ReadonlyMap<string, string>
    }

/** `401`, or a redirect to a login challenge (never a step-up, denial or picker page). */
export function isAuthRefusal(status: number, headers: HeaderBag, url: string): boolean {
  if (status === 401) return true
  if (status < 300 || status >= 400) return false
  const location = headerCI(headers, 'location')
  return (
    isAuthRedirectTarget(location, new URL(url).origin) &&
    URL.canParse(location, url) &&
    authSinkPathKind(new URL(location, url).pathname) !== 'non_challenge'
  )
}

type Entry = readonly [name: string, value: string]
type HeaderClass =
  | SessionHeader['basis']
  | 'repeated'
  /** Only one sign-in of the pair issued it: neither a credential nor known to repeat. */
  | 'unpaired'
  /** The stored session says nothing about this value: a second sign-in has to. */
  | 'unknown'

/** The order headers are left out in: a shared key in `Authorization` never outlives a token that signs in alone. */
const ABLATION_ORDER = [
  'unknown',
  'unpaired',
  'repeated',
  'authorization_field',
  'minted_per_sign_in',
] as const satisfies readonly HeaderClass[]

const accountOf = (identifier: string): string => identifier.trim().toLowerCase()

function classify(
  [name, value]: Entry,
  { compared, identifier }: Pick<SessionHeaderProofInput, 'compared' | 'identifier'>,
): HeaderClass {
  const lower = name.toLowerCase()
  // The identifier Kovo typed is not something the sign-in minted.
  if (accountOf(value) === accountOf(identifier)) return 'repeated'
  const earlier = compared.values.get(lower)
  if (earlier !== undefined && earlier !== value) return 'minted_per_sign_in'
  if (lower === 'authorization' && earlier === value) return 'authorization_field'
  if (compared.kind === 'pair') return earlier === value ? 'repeated' : 'unpaired'
  return compared.companions.get(lower) === value ? 'repeated' : 'unknown'
}

/** Below this many bytes a random value of the same shape could be somebody's real one. */
const MIN_SAME_SHAPE_FORGERY_BYTES = 16
/** Characters a format check tells apart: digits, hex letters and the other letters, in both cases. */
const CHARACTER_RANGES: ReadonlyArray<readonly [first: string, last: string]> = [
  ['0', '9'],
  ['a', 'f'],
  ['g', 'z'],
  ['A', 'F'],
  ['G', 'Z'],
]

/** A value nobody issued, in the shape of `value`, so an app that only checks the format still accepts it. */
function forge([name, value]: Entry): Entry {
  const secret =
    (name.toLowerCase() === 'authorization' ? credentialRemainder(value) : null) ?? value
  const scheme = value.slice(0, value.length - secret.length)
  if (secret.length < MIN_SAME_SHAPE_FORGERY_BYTES)
    return [name, `${scheme}kovo-forge-${randomUUID()}`]
  const forged = [...secret].map(char => {
    const range = CHARACTER_RANGES.find(([first, last]) => char >= first && char <= last)
    if (range === undefined) return char
    const [first, last] = range
    return String.fromCharCode(randomInt(first.charCodeAt(0), last.charCodeAt(0) + 1))
  })
  return [name, scheme + forged.join('')]
}

interface Answer {
  readonly status: number
  readonly ok: boolean
  readonly refused: boolean
  /** The candidates whose value the answer gave; always empty for a URL that never issued one. */
  readonly gives: ReadonlySet<string>
}

/**
 * Replays one URL with exactly these headers; an answer is remembered unless `fresh` asks again. `purpose` labels the
 * request in the run timeline and is no part of what is remembered.
 */
type Ask = (
  url: string,
  sent: readonly Entry[],
  purpose: LoginRequestPurpose,
  options?: { readonly cookie?: string; readonly fresh?: true },
) => Promise<Answer>

export interface SessionHeaderProofInput {
  readonly deps: Pick<
    PersonaAuthStrategyDeps,
    'assertCredentialTarget' | 'credentialFetch' | 'timeoutMs'
  >
  readonly candidates: SessionHeaderCandidates
  readonly compared: HeaderComparison
  /** The identifier the persona signed in with. */
  readonly identifier: string
  /** The operator's verify URL when it is on this origin: asked first. */
  readonly verifyUrl: string | null
  /** Every `GET` the signed-in page was answered `2xx` on that may tell whether the cookies are a session. */
  readonly pages: readonly string[]
  /** The `Cookie` header the signed-in browser would send to a URL; null when it holds none for it. */
  readonly cookieFor: (url: string) => string | null
  readonly scope: CredentialTargetScope
  readonly signal: AbortSignal | undefined
  readonly tenantId: string | null
}

/** Ends the step of a proof whose replay has no answer it can use, so that no step takes it for a refusal. */
class ReplayEnded extends Error {
  readonly why: CredentialUnanswered | Throttled

  constructor(why: CredentialUnanswered | Throttled) {
    super(why.message)
    this.why = why
  }
}

function replayed<T>(step: Result<T, CredentialUnanswered>): T {
  if (isErr(step)) throw new ReplayEnded(step.error)
  return step.value
}

function asker(input: SessionHeaderProofInput, signal: AbortSignal): Ask {
  const { deps, scope, tenantId, candidates } = input
  const known = new Map<string, Answer>()
  return async (url, sent, purpose, { cookie, fresh } = {}) => {
    const key = JSON.stringify([
      url,
      cookie ?? null,
      [...sent].sort(([a], [b]) => (a < b ? -1 : 1)),
    ])
    const answered = fresh ? undefined : known.get(key)
    if (answered !== undefined) return answered
    const target = replayed(
      await deps.assertCredentialTarget(url, scope, 'Session header replay URL'),
    )
    const headers = Object.fromEntries(cookie === undefined ? sent : [...sent, ['Cookie', cookie]])
    const response = replayed(
      await deps.credentialFetch(
        url,
        { method: 'GET', headers, redirect: 'manual' },
        target,
        purpose,
        signal,
        undefined,
        tenantId,
      ),
    )
    const bodyText = async () => replayed(await readAnswer(() => response.text()))
    const { status } = response
    const limit = rateLimitAnswer(status, response.headers, Date.now())
    if (limit !== null) {
      const request = `GET ${sanitizedOriginPath(url) ?? 'a page'}`
      const message = describeRateLimit(
        ...(['The app', request, limit, await bodyText()] as const),
        hiddenValues([...sent.map(([, value]) => value), cookie ?? ''], [input.identifier]),
      )
      const { retryAfterSec } = limit
      throw new ReplayEnded({ kind: 'rate_limited', message, retryAfterSec, observation: null })
    }
    const responseHeaders = Object.fromEntries(response.headers)
    const isIssuer = candidates.issuers.has(url)
    const responseBody = isIssuer ? await bodyText() : undefined
    if (!isIssuer) replayed(await readAnswer(async () => await response.body?.cancel()))
    const answer: Answer = {
      status,
      ok: isHttp2xxStatus(status),
      refused: isAuthRefusal(status, responseHeaders, url),
      gives: isIssuer
        ? headersGivenBy({ responseHeaders, responseBody }, candidates.headers)
        : new Set(),
    }
    known.set(key, answer)
    return answer
  }
}

/**
 * Whether the cookies sign the persona in at `url`: alone, or beside the candidates where those alone are refused. An
 * app may answer a missing cookie session with a `403`; it proves the cookie matters here, never a header.
 */
async function cookieDecides(
  ask: Ask,
  url: string,
  entries: readonly Entry[],
  cookie: string,
): Promise<boolean> {
  if ((await ask(url, [], 'cookies_only', { cookie })).ok) {
    const signedOut = await ask(url, [], 'unauthenticated_baseline')
    return signedOut.refused || signedOut.status === 403
  }
  if (entries.length === 0) return false
  if (!(await ask(url, entries, 'session_with_cookies', { cookie })).ok) return false
  return (await ask(url, entries, 'session_replay')).refused
}

/**
 * Whether the candidates alone open `url` while the cookies do not and it is no public page. Any status but `2xx` counts
 * as closed: an app may answer a missing session with a `403`, `404` or `400`.
 */
async function contestsCookies(
  ask: Ask,
  url: string,
  entries: readonly Entry[],
  cookie: string | null,
): Promise<boolean> {
  if (!(await ask(url, entries, 'session_replay')).ok) return false
  if ((await ask(url, [], 'unauthenticated_baseline')).ok) return false
  return cookie === null || !(await ask(url, [], 'cookies_only', { cookie })).ok
}

/** The same cookies with values nobody issued. */
const forgedCookies = (cookie: string): string =>
  cookie
    .split('; ')
    .map(pair => {
      const at = pair.indexOf('=')
      const [name, value] = forge([pair.slice(0, at), pair.slice(at + 1)])
      return `${name}=${value}`
    })
    .join('; ')

/**
 * Whether the `GET` at `url` gives the candidate `name` to the cookies alone: not to a signed-out request, and not to
 * made-up cookies. A control the app failed to answer (`5xx`) shows nothing.
 */
async function cookiesGive(ask: Ask, url: string, name: string, cookie: string): Promise<boolean> {
  if (!(await ask(url, [], 'cookies_only', { cookie })).gives.has(name)) return false
  const withholds = ({ status, gives }: Answer) => status < 500 && !gives.has(name)
  if (!withholds(await ask(url, [], 'unauthenticated_baseline'))) return false
  return withholds(await ask(url, [], 'forged_credential', { cookie: forgedCookies(cookie) }))
}

type Undecided = { readonly kind: 'unproven'; readonly reason: UnprovenReason }
type Decision =
  | Extract<SessionHeaderProof, { kind: 'proven' | 'cookie_session' }>
  | Undecided
  | { readonly kind: 'compare' }

/** What one witness URL proves (rules 1 to 6 of the module doc). */
async function decide(ask: Ask, url: string, input: SessionHeaderProofInput): Promise<Decision> {
  const { candidates, compared, cookieFor } = input
  const undecided = (reason: UnprovenReason): Decision => ({ kind: 'unproven', reason })
  const classes = new Map([...candidates.headers].map(e => [e[0], classify(e, input)] as const))
  const classOf = ([name]: Entry): HeaderClass => classes.get(name) ?? 'unknown'
  const entries: readonly Entry[] = ABLATION_ORDER.flatMap(wanted =>
    [...candidates.headers].filter(entry => classOf(entry) === wanted),
  )
  if (!(await ask(url, entries, 'session_replay')).ok) return undecided('no_private_witness')
  const cookie = cookieFor(url)
  const nothingKnown = entries.every(entry => classOf(entry) === 'unknown')
  if (cookie !== null || nothingKnown) {
    const signedOut = await ask(url, [], 'unauthenticated_baseline')
    if (!signedOut.refused) return undecided('no_private_witness')
  }
  if (cookie !== null && (await ask(url, [], 'cookies_only', { cookie })).ok)
    return { kind: 'cookie_session' }
  if (nothingKnown) return { kind: 'compare' }

  let kept = entries
  const gates = new Set<string>()
  for (const entry of entries) {
    const rest = kept.filter(other => other !== entry)
    const without = await ask(url, rest, 'header_left_out')
    if (without.ok) kept = rest
    else if (without.refused) gates.add(entry[0])
  }
  const required = kept.filter(([name]) => gates.has(name))
  if (required.some(entry => classOf(entry) === 'unknown')) return { kind: 'compare' }
  const credential = required.flatMap((entry): SessionHeader[] => {
    const basis = classOf(entry)
    if (basis !== 'minted_per_sign_in' && basis !== 'authorization_field') return []
    return [{ name: entry[0], value: entry[1], basis } as SessionHeader]
  })
  const [head, ...tail] = credential
  if (head === undefined)
    return undecided(required.length > 0 ? 'repeated_value' : 'no_private_witness')
  // The session is proven only with this header beside it, and nothing says yet what it is.
  if (kept.some(entry => classOf(entry) === 'unknown')) return { kind: 'compare' }

  /** The kept headers with one of them replaced. */
  const keptWith = ([name, value]: Entry, purpose: LoginRequestPurpose) =>
    ask(
      url,
      kept.map(entry => (entry[0] === name ? [name, value] : entry)),
      purpose,
    )
  for (const { name, value } of credential)
    if (!(await keptWith(forge([name, value]), 'forged_credential')).refused)
      return undecided('not_verified')

  // A stored session qualified its headers together once already.
  if (credential.length > 1 && compared.kind === 'pair')
    for (const { name, value } of credential) {
      const before = compared.values.get(name.toLowerCase())
      if (before === undefined || before === value) continue
      if (!(await keptWith([name, before], 'stale_credential')).refused)
        return undecided('independent_parts')
    }

  const isCredential = ([name]: Entry) => credential.some(header => header.name === name)
  const account = accountOf(input.identifier)
  const identifier: Entry[] = []
  for (const entry of required)
    if (classOf(entry) === 'repeated' && accountOf(entry[1]) === account)
      if ((await keptWith(forge(entry), 'forged_identifier')).refused) identifier.push(entry)
  const others = kept.filter(entry => !isCredential(entry))

  const alive = await ask(url, kept, 'session_recheck', { fresh: true })
  if (!alive.ok || !(await ask(url, others, 'credential_missing')).refused)
    return undecided('unstable')
  return {
    kind: 'proven',
    credential: [head, ...tail],
    identifier: new Map(identifier),
    companions: new Map(
      others.filter(entry => classOf(entry) === 'repeated' && !identifier.includes(entry)),
    ),
  }
}

type PairProof = Exclude<SessionHeaderProof, { kind: 'needs_second_sign_in' }>

/**
 * Prove one origin's candidates (see the module doc) within one step budget (`deps.timeoutMs`). The first witness that
 * decides wins. With both halves of a pair at hand it never asks for another sign-in.
 */
export function proveSessionHeaders(
  input: SessionHeaderProofInput & { readonly compared: { readonly kind: 'pair' } },
): Promise<Result<PairProof, Throttled>>
export function proveSessionHeaders(
  input: SessionHeaderProofInput,
): Promise<Result<SessionHeaderProof, Throttled>>
export async function proveSessionHeaders(
  input: SessionHeaderProofInput,
): Promise<Result<SessionHeaderProof, Throttled>> {
  const { deps, candidates, verifyUrl, signal } = input
  const deadline = AbortSignal.timeout(deps.timeoutMs)
  let throttled: Throttled | null = null
  const until = signal ? AbortSignal.any([signal, deadline]) : deadline
  const ask = asker(input, until)
  const entries = [...candidates.headers]
  const witnesses = new Set([...(verifyUrl === null ? [] : [verifyUrl]), ...candidates.witnesses])
  let unproven: Undecided = { kind: 'unproven', reason: 'no_private_witness' }
  /**
   * `step`'s outcome; null when one of its replays has no answer, and for every step after the app throttled one: it is asked
   * nothing more, and nothing was proved.
   */
  const attempt = async <T>(step: () => Promise<T>): Promise<T | null> => {
    if (deadline.aborted || throttled !== null) return null
    try {
      return await step()
    } catch (error) {
      if (error instanceof KillSwitchTrippedError || signal?.aborted) throw error
      // The time of the proof is over, or a replay has no answer. Anything else is no replay that failed.
      if (error instanceof ReplayEnded) {
        if (error.why.kind === 'rate_limited') throttled = error.why
      } else if (error !== deadline.reason) throw error
      if (unproven.reason === 'no_private_witness')
        unproven = { ...unproven, reason: 'replay_failed' }
      return null
    }
  }
  const cookieStands = async (): Promise<boolean> => {
    for (const url of new Set([...witnesses, ...input.pages])) {
      const cookie = input.cookieFor(url)
      if (cookie === null) continue
      const own = witnesses.has(url) ? entries : []
      if (await attempt(() => cookieDecides(ask, url, own, cookie))) return true
    }
    return false
  }
  const cookiesContested = async (): Promise<boolean> => {
    for (const url of witnesses) {
      const contests = await attempt(() => contestsCookies(ask, url, entries, input.cookieFor(url)))
      if (contests !== false) return true
    }
    return false
  }
  /** Every header that did not repeat is one the cookies give, and there is one: nothing is left for a header to be. */
  const cookiesGiveHeaders = async (): Promise<boolean> => {
    const minted = entries.filter(entry => classify(entry, input) !== 'repeated')
    for (const [name] of minted) {
      let isGiven = false
      for (const url of candidates.issuers) {
        const cookie = input.cookieFor(url)
        if (cookie === null) continue
        isGiven = (await attempt(() => cookiesGive(ask, url, name, cookie))) === true
        if (isGiven) break
      }
      if (!isGiven) return false
    }
    return minted.length > 0
  }
  const judge = async (): Promise<SessionHeaderProof> => {
    for (const url of witnesses) {
      const decided = await attempt(() => decide(ask, url, input))
      if (decided === null) continue
      if (decided.kind === 'compare')
        return {
          kind: 'needs_second_sign_in',
          cookies: (await cookieStands()) ? 'stand' : 'contested',
        }
      if (decided.kind !== 'unproven') return decided
      if (decided.reason !== 'no_private_witness') unproven = decided
    }
    const cookies = (await cookiesContested()) ? 'contested' : 'undecided'
    if (await cookieStands()) return { kind: 'cookie_session' }
    if (cookies === 'undecided' && (await cookiesGiveHeaders())) return { kind: 'cookie_session' }
    return { ...unproven, cookies }
  }
  const proof = await judge()
  return throttled === null ? ok(proof) : err(throttled)
}
