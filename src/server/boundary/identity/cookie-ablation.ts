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
 * be). With no such distinct witness, a shared non-trivial value fails closed: those personas ride
 * one server session.
 *
 * Raw cookie values are never retained: the ledger keeps a truncated SHA-256 digest plus shape.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { createHash } from 'node:crypto'
import { shannonEntropyBitsPerChar } from '../../core/text/entropy.ts'

export type CookieStrength = 0 | 1 | 2 | 3

export interface CookieFingerprint {
  readonly digest: string
  readonly strength: CookieStrength
}

export type JarFingerprint = ReadonlyMap<string, CookieFingerprint>

/** Per-run ledger: origin → persona handle → fingerprinted jar (values never stored). */
export type PersonaCookieLedger = Map<string, Map<string, JarFingerprint>>

export type AuxiliaryCookieReason = 'trivial_value' | 'uniform_with_distinct_witness'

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

const MIN_IDENTITY_ENTROPY_BITS = 48
const MAX_TRIVIAL_VALUE_LENGTH = 8
const MAX_COOKIES_PER_JAR = 64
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

/** Fingerprint a raw cookie jar (`a=1; b=2` or name→value map). Raw values are dropped. */
export function fingerprintCookieJar(cookies: ReadonlyMap<string, string> | string): Map<string, CookieFingerprint> {
  const entries = typeof cookies === 'string' ? parseCookiePairs(cookies) : cookies
  const out = new Map<string, CookieFingerprint>()
  for (const [name, value] of entries) {
    if (out.size >= MAX_COOKIES_PER_JAR) break
    out.set(name, { digest: createHash('sha256').update(value).digest('hex').slice(0, 16), strength: cookieValueStrength(value) })
  }
  return out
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
  if (typeof jar === 'string') return fingerprintCookieJar(jar)
  for (const value of jar.values()) if (typeof value === 'string') return fingerprintCookieJar(jar as ReadonlyMap<string, string>)
  return jar as JarFingerprint
}

/**
 * Behavioral classification of one cookie name over the jars of every authenticated persona on an
 * origin. `undefined` means carrier (including the fail-closed "no distinct witness" case).
 */
function auxiliaryReason(
  name: string,
  jars: ReadonlyMap<string, JarFingerprint>,
): AuxiliaryCookieReason | undefined {
  const holders: JarFingerprint[] = []
  for (const jar of jars.values()) if (jar.has(name)) holders.push(jar)
  const values = holders.map(jar => jar.get(name)!)
  if (values.every(value => value.strength === 0)) return 'trivial_value'
  if (holders.length < 2 || values.some(value => value.digest !== values[0]!.digest)) return undefined
  const strength = values[0]!.strength
  const witnessNames = new Set<string>()
  for (const jar of holders) for (const other of jar.keys()) if (other !== name) witnessNames.add(other)
  for (const other of witnessNames) {
    const digests = new Set<string>()
    let witness = true
    for (const jar of holders) {
      const fp = jar.get(other)
      if (!fp || fp.strength < strength || digests.has(fp.digest)) { witness = false; break }
      digests.add(fp.digest)
    }
    if (witness) return 'uniform_with_distinct_witness'
  }
  return undefined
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
export function findPersonaSessionShares(
  jars: ReadonlyMap<string, JarFingerprint>,
  persona: string,
  candidate: JarFingerprint,
): PersonaSessionShare[] {
  const view = new Map(jars)
  view.set(persona, candidate)
  const { carriers } = classifyIdentityCookies(view)
  const shares: PersonaSessionShare[] = []
  for (const [other, jar] of jars) {
    if (other === persona) continue
    let best: { name: string; strength: number } | null = null
    for (const [name, fp] of candidate) {
      if (fp.strength === 0 || jar.get(name)?.digest !== fp.digest || !carriers.has(name)) continue
      if (!best || fp.strength > best.strength) best = { name, strength: fp.strength }
    }
    if (best) shares.push({ observed: other, cookie: best.name })
  }
  return shares
}

/**
 * Broker hook: note `persona` presenting `cookies` on `origin`. Returns the personas it shares an
 * identity-carrier session with. A sharing persona is not registered, so the first presenter keeps
 * the session and every later presenter of the same session stays quarantined.
 */
export function notePersonaCookieJar(
  ledger: PersonaCookieLedger,
  input: { origin: CanonicalOrigin; persona: string; cookies: ReadonlyMap<string, string> },
): PersonaSessionShare[] {
  const registered = ledger.get(input.origin)
  const candidate = fingerprintCookieJar(input.cookies)
  const shares = registered ? findPersonaSessionShares(registered, input.persona, candidate) : []
  if (shares.length > 0) return shares
  const jars = registered ?? registerOrigin(ledger, input.origin)
  jars.delete(input.persona)
  if (jars.size >= MAX_PERSONAS_PER_ORIGIN) jars.delete(jars.keys().next().value!)
  jars.set(input.persona, candidate)
  return []
}

function registerOrigin(ledger: PersonaCookieLedger, origin: string): Map<string, JarFingerprint> {
  if (ledger.size >= MAX_ORIGINS_PER_LEDGER) ledger.delete(ledger.keys().next().value!)
  const jars = new Map<string, JarFingerprint>()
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
