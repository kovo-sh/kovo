/**
 * Behavioral identity-cookie detection (`IdentityCarrierSet`).
 *
 * Which cookies carry a persona's server-side identity is decided from the cookie *values* across
 * the authenticated personas of one origin — never from the cookie *name*. Cookie names are
 * attacker-/framework-chosen strings (`c_9f2a`, `__Secure-x.0`, `auth_provider_sid`), so a
 * name denylist is whack-a-mole in both directions: it misses opaque session names (missed
 * quarantine → evidence from the wrong actor) and catches auxiliary names (false quarantine).
 *
 * Signals, strongest first (`CookieStrength`):
 *  - 3 `jwt`:    a 3-segment `a.b.c` token;
 *  - 2 `opaque`: Shannon entropy (bits per char × length) >= 48 bits;
 *  - 1 `weak`:   a non-trivial but low-entropy handle (`session_b`);
 *  - 0 `trivial`: a URL / origin / path, a boolean, or a short (<= 8 chars) locale/theme/flag value.
 *
 * A cookie name is NOT an identity carrier when its value is trivial, or when it is identical across
 * every persona that holds it while another cookie, at least as strong, is pairwise distinct across
 * those same personas (that other cookie is what tells the identities apart; the uniform one cannot
 * be). The same holds when only some personas share a value, but there only for a guessable value (see
 * `isGuessable`: a sign-in time in seconds, equal for two sign-ins within one second): a session token
 * that some personas share and others do not stays a carrier beside any witness. With no such distinct
 * witness, a shared non-trivial value fails closed: those personas ride one server session.
 *
 * Raw cookie values are never retained: the ledger keeps a truncated SHA-256 digest plus shape.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { createHash } from 'node:crypto'
import { shannonEntropyBitsPerChar } from '../../core/text/entropy.ts'
import { assertNever } from '../../../shared/run-status.ts'

export type CookieStrength = 0 | 1 | 2 | 3

export interface CookieFingerprint {
  readonly digest: string
  readonly strength: CookieStrength
  /** Too few possible values to be a session token (`isGuessable`), so two sign-ins can hold one by chance. */
  readonly guessable: boolean
}

export type JarFingerprint = ReadonlyMap<string, CookieFingerprint>

/** A fingerprinted jar; `clipped` = `omitted` cookies past the ceiling were never compared, so absence proves nothing. */
export type JarReading =
  | { readonly kind: 'complete'; readonly cookies: JarFingerprint }
  | { readonly kind: 'clipped'; readonly cookies: JarFingerprint; readonly omitted: number }

/** Per-run ledger: origin → persona handle → fingerprinted jar (values never stored). */
export type PersonaCookieLedger = Map<string, Map<string, JarReading>>

export type AuxiliaryCookieReason = 'trivial_value' | 'uniform_with_distinct_witness' | 'guessable_with_distinct_witness'

export interface IdentityCarrierSet {
  /** Cookie names whose values carry (or may carry, fail-closed) per-persona identity. */
  readonly carriers: ReadonlySet<string>
  /** Cookie names proven not to carry identity, with the behavioral reason. */
  readonly auxiliary: ReadonlyMap<string, AuxiliaryCookieReason>
}

export interface PersonaSessionShare {
  /** The other persona presenting the same identity-carrier value. */
  readonly observed: string
  /** The strongest shared identity carrier (name only). */
  readonly cookie: string
}

/** Whether a persona rides another persona's server session. */
export type SessionShareReading =
  | { readonly kind: 'distinct' }
  | { readonly kind: 'shared'; readonly shares: readonly PersonaSessionShare[] }
  /** No share among the compared cookies, but `omitted` were not compared: never read as distinct. */
  | { readonly kind: 'unproven_clipped'; readonly omitted: number }

const MIN_IDENTITY_ENTROPY_BITS = 48
/** 2^24 times fewer values than the 64 bits a session token needs (OWASP); a time in seconds has 31 bits. */
const GUESSABLE_BELOW_BITS = 40
const MAX_TRIVIAL_VALUE_LENGTH = 8
/** What Chromium and Firefox keep per registrable domain, so no jar a browser filled is ever clipped. */
const MAX_COOKIES_PER_JAR = 180
const MAX_PERSONAS_PER_ORIGIN = 64
const MAX_ORIGINS_PER_LEDGER = 256
const jwtShape = /^[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$/
const urlShape = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/)/i
const booleanShape = /^(?:true|false)$/i

/** Unquote + percent-decode one cookie value (undecodable percent escapes keep the unquoted bytes). */
export function decodeCookieValue(raw: string): string {
  const unquoted = raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"') ? raw.slice(1, -1) : raw
  try {
    return decodeURIComponent(unquoted)
  } catch {
    return unquoted
  }
}

/**
 * Structural non-secret cookie value shapes (name-agnostic): a URL / origin / path or a boolean flag.
 * Shared with exact-scrub needle admission so both cookie judgements read the value, never the name.
 */
export function isStructuralCookieValue(raw: string): boolean {
  const value = decodeCookieValue(raw.trim())
  return urlShape.test(value) || booleanShape.test(value)
}

/** Value-shape strength of one cookie value (see module doc). Name-agnostic by construction. */
export function cookieValueStrength(raw: string): CookieStrength {
  const value = decodeCookieValue(raw.trim())
  if (value.length <= MAX_TRIVIAL_VALUE_LENGTH || urlShape.test(value) || booleanShape.test(value)) return 0
  if (jwtShape.test(value)) return 3
  return shannonEntropyBitsPerChar(value) * value.length >= MIN_IDENTITY_ENTROPY_BITS ? 2 : 1
}

/** True when a single cookie value is identity-shaped on its own (high-entropy or JWT). */
export function isBehavioralIdentityCookie(value: string): boolean {
  return cookieValueStrength(value) >= 2
}

/**
 * Whether a value is a plain whole number below 2^40, so at most 13 decimal digits. Its size is read, not
 * its Shannon entropy, which rates a random 10-character token as weak as a time. Any value that is not a
 * plain number counts as a possible session token.
 */
function isGuessable(raw: string): boolean {
  const value = decodeCookieValue(raw.trim())
  const number = Number(value)
  return Number.isInteger(number) && String(number) === value && number >= 0 && number < 2 ** GUESSABLE_BELOW_BITS
}

const fingerprintOf = (value: string): CookieFingerprint => ({
  digest: createHash('sha256').update(value).digest('hex').slice(0, 16),
  strength: cookieValueStrength(value),
  guessable: isGuessable(value),
})

/** Fingerprint a raw name→value cookie jar for the ledger. Raw values are dropped. */
function fingerprintCookieJar(jar: ReadonlyMap<string, string>): JarReading {
  const cookies = new Map<string, CookieFingerprint>()
  let omitted = 0
  for (const [name, value] of jar) {
    if (cookies.size < MAX_COOKIES_PER_JAR) cookies.set(name, fingerprintOf(value))
    else omitted += 1
  }
  return omitted === 0 ? { kind: 'complete', cookies } : { kind: 'clipped', cookies, omitted }
}

function parseCookiePairs(header: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of header.split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    out.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim())
  }
  return out
}

/** A persona's cookie jar: raw `a=1; b=2`, raw name→value map, or an already fingerprinted jar. */
export type CookieJarInput = string | ReadonlyMap<string, string> | JarFingerprint

function toJarFingerprint(jar: CookieJarInput): JarFingerprint {
  const out = new Map<string, CookieFingerprint>()
  for (const [name, value] of typeof jar === 'string' ? parseCookiePairs(jar) : jar)
    out.set(name, typeof value === 'string' ? fingerprintOf(value) : value)
  return out
}

/**
 * Whether a cookie other than `name`, at least as strong as the value `sharers` share under it, differs
 * between every two of them and from its value in each of `outsiders`.
 */
function hasDistinctWitness(name: string, sharers: readonly JarFingerprint[], outsiders: readonly JarFingerprint[]): boolean {
  const [first, ...rest] = sharers
  const shared = first?.get(name)
  if (!first || !shared) return false
  for (const [other, own] of first) {
    if (other === name) continue
    const values = [own, ...rest.map(jar => jar.get(other))]
    const digests = new Set(values.map(value => value?.digest))
    if (
      values.every(value => value !== undefined && value.strength >= shared.strength) &&
      digests.size === sharers.length &&
      outsiders.every(jar => !jar.has(other) || !digests.has(jar.get(other)!.digest))
    ) return true
  }
  return false
}

/**
 * Behavioral classification of one cookie name over the jars of every authenticated persona on an
 * origin. `undefined` means carrier (including the fail-closed "no distinct witness" case).
 */
function auxiliaryReason(
  name: string,
  jars: ReadonlyMap<string, JarFingerprint>,
): AuxiliaryCookieReason | undefined {
  const byDigest = new Map<string, { readonly value: CookieFingerprint; readonly holders: JarFingerprint[] }>()
  for (const jar of jars.values()) {
    const value = jar.get(name)
    if (!value) continue
    const group = byDigest.get(value.digest)
    if (group) group.holders.push(jar)
    else byDigest.set(value.digest, { value, holders: [jar] })
  }
  const groups = [...byDigest.values()]
  if (groups.every(({ value }) => value.strength === 0)) return 'trivial_value'
  const shared = groups.filter(({ value, holders }) => value.strength > 0 && holders.length > 1)
  if (shared.length === 0) return undefined
  if (groups.length === 1) return hasDistinctWitness(name, groups[0]!.holders, []) ? 'uniform_with_distinct_witness' : undefined
  const setAside = shared.every(({ value, holders }) =>
    value.guessable && hasDistinctWitness(name, holders, [...jars.values()].filter(jar => !holders.includes(jar))))
  return setAside ? 'guessable_with_distinct_witness' : undefined
}

/**
 * Classify which cookie names carry persona identity on one origin, from the cookie jars of all its
 * authenticated personas (`handle → jar`). Pure; no cookie-name matching of any kind.
 */
export function classifyIdentityCookies(
  personaCookiesByHandle: ReadonlyMap<string, CookieJarInput> | Readonly<Record<string, CookieJarInput>>,
): IdentityCarrierSet {
  const source = personaCookiesByHandle instanceof Map ? personaCookiesByHandle : new Map(Object.entries(personaCookiesByHandle))
  const jars = new Map<string, JarFingerprint>()
  for (const [handle, cookies] of source) jars.set(handle, toJarFingerprint(cookies))
  const carriers = new Set<string>()
  const auxiliary = new Map<string, AuxiliaryCookieReason>()
  for (const jar of jars.values()) {
    for (const name of jar.keys()) {
      if (carriers.has(name) || auxiliary.has(name)) continue
      const reason = auxiliaryReason(name, jars)
      if (reason) auxiliary.set(name, reason)
      else carriers.add(name)
    }
  }
  return { carriers, auxiliary }
}

/**
 * Personas on `origin` that present the same identity-carrier value as `persona` (sharing one server
 * session). The carrier set is re-derived over the registered jars plus this candidate jar.
 */
function findPersonaSessionShares(
  jars: ReadonlyMap<string, JarReading>,
  persona: string,
  candidate: JarReading,
): SessionShareReading {
  const others = [...jars].filter(([other]) => other !== persona)
  if (others.length === 0) return { kind: 'distinct' }
  const view = new Map(others.map(([other, jar]) => [other, jar.cookies]))
  view.set(persona, candidate.cookies)
  const { carriers } = classifyIdentityCookies(view)
  const shares: PersonaSessionShare[] = []
  for (const [other, { cookies }] of others) {
    let best: { name: string; strength: number } | null = null
    for (const [name, fp] of candidate.cookies) {
      if (fp.strength === 0 || cookies.get(name)?.digest !== fp.digest || !carriers.has(name)) continue
      if (!best || fp.strength > best.strength) best = { name, strength: fp.strength }
    }
    if (best) shares.push({ observed: other, cookie: best.name })
  }
  if (shares.length > 0) return { kind: 'shared', shares }
  const omitted = [candidate, ...others.map(([, jar]) => jar)].reduce((sum, jar) => sum + (jar.kind === 'clipped' ? jar.omitted : 0), 0)
  return omitted > 0 ? { kind: 'unproven_clipped', omitted } : { kind: 'distinct' }
}

/** Why `persona`'s request must not be sent under this reading; `null` when its session is its own. */
export function sessionShareRefusal(reading: SessionShareReading, persona: string): string | null {
  switch (reading.kind) {
    case 'distinct':
      return null
    case 'shared':
      return (
        `Persona scope mismatch: the credential for "${persona}" is the session of another persona; no request was sent. ` +
        `Re-mint this persona's login before scanning.`
      )
    case 'unproven_clipped':
      return (
        `Persona session unproven: ${reading.omitted} cookies past the ${MAX_COOKIES_PER_JAR} Kovo compares per persona were not ` +
        `compared, so "${persona}" may ride another persona's session; no request was sent. Sign this persona in again with fewer cookies.`
      )
    default:
      return assertNever(reading, 'SessionShareReading')
  }
}

/** One persona presenting its session cookies on one origin. */
export interface PersonaCookiePresentation {
  readonly origin: CanonicalOrigin
  readonly persona: string
  readonly cookies: ReadonlyMap<string, string>
}

/** Whether `ledger` holds the presented session as another persona's; registers nothing. */
export const readPersonaSessionShare = (
  ledger: PersonaCookieLedger,
  { origin, persona, cookies }: PersonaCookiePresentation,
): SessionShareReading =>
  findPersonaSessionShares(ledger.get(origin) ?? new Map(), persona, fingerprintCookieJar(cookies))

/**
 * Broker hook: note `persona` presenting `cookies` on `origin`. Only a `distinct` persona is
 * registered, so the first presenter keeps the session and every later presenter of the same (or a
 * not fully compared) session stays quarantined.
 */
export function notePersonaCookieJar(
  ledger: PersonaCookieLedger,
  input: PersonaCookiePresentation,
): SessionShareReading {
  const registered = ledger.get(input.origin)
  const candidate = fingerprintCookieJar(input.cookies)
  const reading = findPersonaSessionShares(registered ?? new Map(), input.persona, candidate)
  if (reading.kind !== 'distinct') return reading
  const jars = registered ?? registerOrigin(ledger, input.origin)
  jars.delete(input.persona)
  if (jars.size >= MAX_PERSONAS_PER_ORIGIN) jars.delete(jars.keys().next().value!)
  jars.set(input.persona, candidate)
  return reading
}

function registerOrigin(ledger: PersonaCookieLedger, origin: string): Map<string, JarReading> {
  if (ledger.size >= MAX_ORIGINS_PER_LEDGER) ledger.delete(ledger.keys().next().value!)
  const jars = new Map<string, JarReading>()
  ledger.set(origin, jars)
  return jars
}

/** Drop every registered jar of `persona` (re-mint / eviction). */
export function forgetPersonaCookieJars(ledger: PersonaCookieLedger, persona: string): void {
  for (const [origin, jars] of ledger) {
    jars.delete(persona)
    if (jars.size === 0) ledger.delete(origin)
  }
}
