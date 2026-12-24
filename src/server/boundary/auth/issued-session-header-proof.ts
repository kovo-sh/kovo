/**
 * Behavioral proof that a sign-in-issued request header is a session credential, never a tenant or project selector the
 * sign-in happened to return. `issued-session-headers.ts` only nominates candidates by value flow; each origin then
 * answers for itself, on safe `GET`s the signed-in page sent, by status alone (no response body is ever read):
 *   1. private: the candidates alone are answered `2xx` and nothing at all is refused as signed out (`401` or a login
 *      redirect, never a `403`). When the cookie jar alone is answered `2xx` too, the cookies are the session;
 *   2. minted: a credential's value changes from one sign-in to the next. A value that repeats is a selector or a static
 *      key and is never admitted, except in `Authorization` (RFC 9110 §11.6.2), the one field that is a credential by
 *      definition. Only a second sign-in, or a stored session that already qualified the header, can tell;
 *   3. necessary: headers are left out one by one, repeated ones first, and stay out while the answer is `2xx`; a
 *      credential is one whose absence is then refused;
 *   4. verified: a made-up value in its place is refused, so the app checks the value and not just its presence;
 *   5. bound: several credentials are one session only if each one's earlier value is refused among the later others;
 *   6. alive: a closing replay of exactly what is kept is `2xx`, and the same without the credentials is refused.
 * The other required headers are companions: reported, never owned. A throttled replay stops the proof at once: nothing
 * was learned, and the typed error carries the wait. A witness that decides nothing hands over to the next one.
 */
import { randomInt, randomUUID } from 'node:crypto'
import { credentialRemainder } from '../../core/http/auth-credentials.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  authSinkPathKind,
  isAuthRedirectTarget,
  isHttp2xxStatus,
} from '../../core/http/next-flight.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { SessionHeaderCandidates } from './issued-session-headers.ts'
import {
  PersonaRateLimitedError,
  type CredentialTargetScope,
  type PersonaAuthStrategyDeps,
} from './persona-auth-types.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'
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

declare const sessionHeaderBrand: unique symbol

/** A header that may be a credential: built only by {@link classify}, from two sign-ins or the `Authorization` rule. */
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
      /** Required headers that are no credential (a tenant selector): never owned by the vault, never needles. */
      readonly companions: ReadonlyMap<string, string>
      /** Values the kept headers made redundant although they sign the persona in on their own: secrets, not sent. */
      readonly spare: readonly string[]
    }
  | {
      readonly kind: 'cookie_session'
      readonly companions: ReadonlyMap<string, string>
      readonly spare: readonly string[]
    }
  /** A required header no earlier sign-in says anything about. `cookieStands`: the cookies are a session regardless. */
  | { readonly kind: 'needs_second_sign_in'; readonly cookieStands: boolean }
  | {
      readonly kind: 'unproven'
      readonly reason: UnprovenReason
      readonly companions: ReadonlyMap<string, string>
    }

/** What one sign-in was issued, in memory only: the first half of a pair. */
export interface SignInGeneration {
  /** Candidate header name to value, per origin. */
  readonly byOrigin: ReadonlyMap<string, ReadonlyMap<string, string>>
  /** RFC 6238 time step of the code this sign-in submitted; null when it submitted none from a seed. */
  readonly usedTotpStep: number | null
}

/** The earlier values a sign-in's headers are compared with; every name is lower-case. */
export type HeaderComparison =
  /** The sign-in right before this one: it says something about every header. */
  | { readonly kind: 'pair'; readonly values: ReadonlyMap<string, string> }
  /** The stored session: it knows only the headers it qualified and the companions it recorded. */
  | {
      readonly kind: 'held'
      readonly values: ReadonlyMap<string, string>
      readonly companions: ReadonlySet<string>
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
type HeaderClass = SessionHeader['basis'] | 'repeated' | 'unknown'

/** The order headers are left out in: what is certainly no credential goes first, `Authorization` last. */
const ABLATION_ORDER = [
  'unknown',
  'repeated',
  'minted_per_sign_in',
  'authorization_field',
] as const satisfies readonly HeaderClass[]

const accountOf = (identifier: string): string => identifier.trim().toLowerCase()

function classify(
  [name, value]: Entry,
  { compared, identifier }: Pick<SessionHeaderProofInput, 'compared' | 'identifier'>,
): HeaderClass {
  const lower = name.toLowerCase()
  if (lower === 'authorization') return 'authorization_field'
  // The identifier Kovo typed is not something the sign-in minted.
  if (accountOf(value) === accountOf(identifier)) return 'repeated'
  const earlier = compared.values.get(lower)
  if (earlier !== undefined && earlier !== value) return 'minted_per_sign_in'
  if (compared.kind === 'pair' || compared.companions.has(lower)) return 'repeated'
  return 'unknown'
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
}

/** Replays one URL with exactly these headers; an answer is remembered unless `fresh` asks again. */
type Ask = (
  url: string,
  sent: readonly Entry[],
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

function asker(input: SessionHeaderProofInput, signal: AbortSignal): Ask {
  const { deps, scope, tenantId } = input
  const known = new Map<string, Answer>()
  return async (url, sent, { cookie, fresh } = {}) => {
    const key = JSON.stringify([
      url,
      cookie ?? null,
      [...sent].sort(([a], [b]) => (a < b ? -1 : 1)),
    ])
    const answered = fresh ? undefined : known.get(key)
    if (answered !== undefined) return answered
    const target = await deps.assertCredentialTarget(url, scope, 'Session header replay URL')
    const headers = Object.fromEntries(cookie === undefined ? sent : [...sent, ['Cookie', cookie]])
    const response = await deps.credentialFetch(
      url,
      { method: 'GET', headers, redirect: 'manual' },
      target,
      signal,
      undefined,
      tenantId,
    )
    await response.body?.cancel()
    const { status } = response
    const limit = rateLimitAnswer(status, response.headers, Date.now())
    if (limit !== null)
      throw new PersonaRateLimitedError(
        describeRateLimit('The app', `GET ${sanitizedOriginPath(url) ?? 'a page'}`, limit),
        limit.retryAfterSec,
      )
    const answer = {
      status,
      ok: isHttp2xxStatus(status),
      refused: isAuthRefusal(status, Object.fromEntries(response.headers), url),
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
  if ((await ask(url, [], { cookie })).ok) {
    const signedOut = await ask(url, [])
    return signedOut.refused || signedOut.status === 403
  }
  if (entries.length === 0 || !(await ask(url, entries, { cookie })).ok) return false
  return (await ask(url, entries)).refused
}

type Decision =
  | Exclude<SessionHeaderProof, { kind: 'needs_second_sign_in' }>
  | { readonly kind: 'compare' }

/** What one witness URL proves (rules 1 to 6 of the module doc). */
async function decide(ask: Ask, url: string, input: SessionHeaderProofInput): Promise<Decision> {
  const { candidates, compared, cookieFor } = input
  const undecided = (reason: UnprovenReason, companions: readonly Entry[] = []): Decision => ({
    ...{ kind: 'unproven', reason, companions: new Map(companions) },
  })
  const classes = new Map([...candidates.headers].map(e => [e[0], classify(e, input)] as const))
  const classOf = ([name]: Entry): HeaderClass => classes.get(name) ?? 'unknown'
  const entries: readonly Entry[] = ABLATION_ORDER.flatMap(wanted =>
    [...candidates.headers].filter(entry => classOf(entry) === wanted),
  )
  if (!(await ask(url, entries)).ok) return undecided('no_private_witness')
  const cookie = cookieFor(url)
  const nothingKnown = entries.every(entry => classOf(entry) === 'unknown')
  if ((cookie !== null || nothingKnown) && !(await ask(url, [])).refused)
    return undecided('no_private_witness')
  if (cookie !== null && (await ask(url, [], { cookie })).ok) {
    // The headers sign in alone as well, so one of them is a live token whatever its name.
    return { kind: 'cookie_session', companions: new Map(), spare: entries.map(([, v]) => v) }
  }
  if (nothingKnown) return { kind: 'compare' }

  let kept = entries
  const gates = new Set<string>()
  for (const entry of entries) {
    const rest = kept.filter(other => other !== entry)
    const without = await ask(url, rest)
    if (without.ok) kept = rest
    else if (without.refused) gates.add(entry[0])
  }
  const required = kept.filter(([name]) => gates.has(name))
  if (required.some(entry => classOf(entry) === 'unknown')) return { kind: 'compare' }
  let credential = required.flatMap((entry): SessionHeader[] => {
    const basis = classOf(entry)
    if (basis !== 'minted_per_sign_in' && basis !== 'authorization_field') return []
    return [{ name: entry[0], value: entry[1], basis } as SessionHeader]
  })
  if (credential.length === 0)
    return required.length > 0 ? undecided('repeated_value', kept) : undecided('no_private_witness')

  /** The kept headers with one of them replaced. */
  const keptWith = ([name, value]: Entry) =>
    ask(
      url,
      kept.map(entry => (entry[0] === name ? [name, value] : entry)),
    )
  for (const { name, value } of credential)
    if (!(await keptWith(forge([name, value]))).refused) return undecided('not_verified')

  if (credential.length > 1) {
    const earlier = credential.flatMap(({ name, value }): Entry[] => {
      const before = compared.values.get(name.toLowerCase())
      return before === undefined || before === value ? [] : [[name, before]]
    })
    // The stored session qualified these together once already; one it never held has to be compared first.
    if (compared.kind === 'held') {
      if (earlier.length < credential.length) return { kind: 'compare' }
    } else {
      let bound = true
      for (const part of earlier) bound &&= (await keptWith(part)).refused
      if (!bound) credential = credential.filter(({ basis }) => basis === 'authorization_field')
    }
  }
  const [head, ...tail] = credential
  if (head === undefined) return undecided('independent_parts')

  const isCredential = ([name]: Entry) => credential.some(header => header.name === name)
  const account = accountOf(input.identifier)
  const identifier: Entry[] = []
  for (const entry of required)
    if (classOf(entry) === 'repeated' && accountOf(entry[1]) === account)
      if ((await keptWith(forge(entry))).refused) identifier.push(entry)
  const others = kept.filter(entry => !isCredential(entry))
  const dropped = entries.filter(e => !kept.includes(e) && classOf(e) !== 'repeated')
  const spare = dropped.length > 0 && (await ask(url, [...others, ...dropped])).ok ? dropped : []

  const alive = await ask(url, kept, { fresh: true })
  if (!alive.ok || !(await ask(url, others)).refused) return undecided('unstable')
  return {
    kind: 'proven',
    credential: [head, ...tail],
    identifier: new Map(identifier),
    companions: new Map(others.filter(entry => !identifier.includes(entry))),
    spare: spare.map(([, value]) => value),
  }
}

type PairProof = Exclude<SessionHeaderProof, { kind: 'needs_second_sign_in' }>

/**
 * Prove one origin's candidates (see the module doc) within one step budget (`deps.timeoutMs`). The first witness that
 * decides wins. With both halves of a pair at hand it never asks for another sign-in.
 */
export function proveSessionHeaders(
  input: SessionHeaderProofInput & { readonly compared: { readonly kind: 'pair' } },
): Promise<PairProof>
export function proveSessionHeaders(input: SessionHeaderProofInput): Promise<SessionHeaderProof>
export async function proveSessionHeaders(
  input: SessionHeaderProofInput,
): Promise<SessionHeaderProof> {
  const { deps, candidates, verifyUrl, signal } = input
  const deadline = AbortSignal.timeout(deps.timeoutMs)
  const ask = asker(input, signal ? AbortSignal.any([signal, deadline]) : deadline)
  const entries = [...candidates.headers]
  const witnesses = new Set([...(verifyUrl === null ? [] : [verifyUrl]), ...candidates.witnesses])
  let unproven: Extract<Decision, { kind: 'unproven' }> = {
    ...{ kind: 'unproven', reason: 'no_private_witness', companions: new Map() },
  }
  /** `step`'s outcome; null when its replays failed. A stopped or throttled sign-in stays stopped. */
  const attempt = async <T>(step: () => Promise<T>): Promise<T | null> => {
    if (deadline.aborted) return null
    try {
      return await step()
    } catch (error) {
      if (error instanceof KillSwitchTrippedError || error instanceof PersonaRateLimitedError)
        throw error
      if (signal?.aborted) throw error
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
  for (const url of witnesses) {
    const decided = await attempt(() => decide(ask, url, input))
    if (decided === null) continue
    if (decided.kind === 'compare')
      return { kind: 'needs_second_sign_in', cookieStands: await cookieStands() }
    if (decided.kind !== 'unproven') return decided
    if (decided.reason !== 'no_private_witness') unproven = decided
  }
  return (await cookieStands())
    ? { kind: 'cookie_session', companions: unproven.companions, spare: [] }
    : unproven
}
