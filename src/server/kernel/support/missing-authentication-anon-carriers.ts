/**
 * Anonymous-session carriers for the `missing_authentication` (`CWE-306`) auth-state differential (EXP-S2 D4).
 *
 * A server-rendered app hands every anonymous browser a session cookie and renders a form synchronizer (CSRF) field
 * into each form, so a real anonymous form submit carries a `Cookie` header and a token-named body field. Neither is
 * a principal credential, but a header-name or key-name test cannot tell them from one, and freshly minted to an
 * anonymous caller is NOT proof a session is anonymous (a magic-link / invite / SSO `GET` signs the caller in). This
 * module decides it from host-recorded VALUE provenance only (never cookie / field / route vocabulary), fail closed:
 *   1. a bare-anonymous exchange: an anonymous actor handle, no query or URL userinfo, only well-formed transport
 *      headers plus `Cookie`, and the shared credentialless predicate holds once `Cookie` is set aside;
 *   2. an ISSUER is a bare-anonymous, body-less `GET` / `HEAD` of exactly the probe's own origin and path served a 2xx:
 *      it carries nothing that could authenticate it beyond anonymous cookies (rule 3) and the probe's own path;
 *   3. walking host order, a bare-anonymous exchange is an anonymous-session exchange iff every `Cookie` pair it sends
 *      was served by `Set-Cookie` to an EARLIER anonymous-session issuer on the same origin while that value had never
 *      appeared in any earlier request, no exchange before the probe other than issuers sent that value (a sign-in the
 *      lifecycle rule cannot name may elevate a session in place; later use is rule 8's), and it is no credential-lifecycle exchange once
 *      its form synchronizers are set aside;
 *   4. a body field is a form synchronizer iff every recorded value of that key equals a `type="hidden"` `<input>` of
 *      the same `name` that an earlier anonymous-session issuer on the same origin was served;
 *   5. taint: an exchange whose cookie or synchronizer values appear anywhere in the request plane or `Set-Cookie` of a
 *      NON-anonymous-session exchange is excluded, and the walk repeats until no exclusion changes it;
 *   6. a `Set-Cookie` line that folds several cookies (a comma outside an IMF-fixdate `Expires`) or a malformed
 *      `Cookie` pair never mints and never counts as anonymous;
 *   7. (subtracted: a cookie name the anonymous response mints is no veto of its own; it joins rule 8's session):
 *      a fresh pair `Set-Cookie` serves to an anonymous-session PROBE counts as minted for LATER exchanges (rule 3), so
 *      its rule-8 witness continues the anonymous session instead of tainting it (rule 5);
 *   8. post-probe witness (`sessionStaysAnonymous`), required of every probe that sends or is served a cookie (a
 *      sign-in or pending-signup the lifecycle rule cannot name may elevate the session, rotated, in place or by a
 *      freshly minted cookie name): the post-probe session is every pair the probe sent, overwritten or extended by
 *      every non-empty pair its response sets (an empty / deleting or unparseable `Set-Cookie` fails closed); the FIRST later exchange
 *      carrying any of the session's values is a bare-anonymous replay of the sibling guard's request carrying
 *      EXACTLY the post-probe session pairs, served a typed `unauthenticated` outcome, while a wire-authenticated
 *      replay of that same request is served a non-denied 2xx, authenticated by its `Cookie` alone (R3-05 review: a
 *      replay that also carries a bearer / API-key header, on the request or the wire, proves a route that may never
 *      read the session cookie, so its 401 for the session proves nothing; ABN R5: a double-submit synchronizer header
 *      copying the value of one cookie the probe sent and did not re-set, beside another cookie, is no second
 *      credential; ABN R6: after redaction that copy is proven by the sealed broker binding, `hostMirrorHeader`, and
 *      the replay carries no binder-attached companion field and only carrier fields the witness carries too); its
 *      cookie names must include every name
 *      the witness carries (ABN R4: an anonymous jar of only a CSRF cookie never holds the persona's session name, so
 *      name equality is unsatisfiable; R3-05 review: a name the probe freshly mints that no authenticated replay
 *      carries leaves the witness's refusal vacuous, as the guard may never read that name); and every exchange
 *      strictly between the probe and that replay provably did not commit, or is a safe-method read repeating a request
 *      its actor sent before the first anonymous-session issuer (R3-05 review: a side-channel sign-in such as a
 *      device-pairing code elevates the session without its cookie value, and a revocation committed before the replay,
 *      even by a method-safe GET link, would make its 401 describe another session state); the window from the first
 *      anonymous-session issuer to the probe is quiet the same way, bar issuers and the probe's own operation (R3-05
 *      review: a one-shot side-channel sign-in that the probe itself consumes leaves no post-probe trace); that first
 *      issuer precedes the probe (R3-05 review: a session the probe mints itself has no pre-session read anchor).
 * Request bodies are read only from one sealed `EvidenceView` (the injected `sealedBodies`: raw wire text wins over a
 * pre-parsed record; a body the seal cannot observe is an unobserved request plane that may carry ANY value, so it
 * taints, blocks minting and never proves a body-less issuer or an equal request).
 * Pure and synchronous: no I/O, clocks, randomness or module-level mutable state.
 */
import type {
  HostWireAuthCustody,
  WireCredentialProvenance,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { collectJsonLeavesBounded } from './bounded-json-walk.ts'
import { isHostCsrfScrubDigest } from './host-csrf-placeholder.ts'

/** Body field `[key, value]`; `value` is null when the wire value could not be isolated (never matches). */
export type BodyField = readonly [string, string | null]
/**
 * The receipt transcript entry fields this module reads (structurally a `ReceiptTranscriptEntry`: kernel.k2 support
 * never imports the receipt modules upward).
 */
export interface AnonCarrierEntry {
  readonly exchangeId: string
  readonly origin?: string
  readonly step: ImpactStep
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  /** Broker wire-auth custody: one atom per pre-redaction `Cookie` pair (names and run-scoped HMACs only). */
  readonly wireAuthCustody?: Readonly<HostWireAuthCustody>
  /** ABN R6: the broker CSRF binder's pre-redaction, names-only wire binding (`hostMirrorHeader`). */
  readonly csrfWireBinding?: Readonly<WireCsrfBinding>
  /** Host scrub fact over the whole request plane and the received text (re-derived by `bare` only, see there). */
  readonly requestPlaneVaultScrubbed?: boolean
  readonly carrierText?: string
}
type Entry = AnonCarrierEntry
/** A request body read from sealed wire custody: its raw text, none sent, or unobserved (fail closed). */
export type SealedBody =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'none' }
  | { readonly kind: 'unobserved' }
/** Rule-8 typed-outcome class: refused as unauthenticated, provably not committed (another denial), or neither. */
export type AnonWitnessOutcome = 'unauthenticated' | 'uncommitted' | 'other'

export interface AnonCarrierRules {
  /** Empty or anonymous actor handle. */
  readonly anonymousHandle: (handle: string | null | undefined) => boolean
  /** A well-formed transport request header (never a credential carrier). */
  readonly transportHeader: (h: [string, string]) => boolean
  /** Credential-lifecycle request or minted-credential response, treating `exempt` keys as synchronizers. */
  readonly lifecycle: (step: ImpactStep, exempt: ReadonlySet<string>) => boolean
  /** Every request body field the caller's lifecycle rule reads. */
  readonly bodyFields: (step: ImpactStep) => readonly BodyField[]
  /**
   * Shared kernel primitives, injected so this leaf imports no confirmation-kernel module (it stays out of the kernel
   * file SCC): the credentialless predicate (`isCredentiallessEntry`), a 2xx wire status, the request-identity
   * selections bound through `bindEvidence` (`sameTarget`, `issuesForProbe`), the typed-outcome fold and every
   * entry's request body from ONE sealed `EvidenceView` (index-aligned with `entries`).
   */
  readonly credentialless: (e: Entry) => boolean
  readonly wire2xx: (status: number | null | undefined) => boolean
  /** Same origin, method, exact target and decoded operation (request bodies are compared here, from the seal). */
  readonly sameTarget: (a: Entry, b: Entry) => boolean
  /** Rule 2: `issuer` addresses exactly the probe's origin and path, and is still the probe's decoded operation. */
  readonly issuesForProbe: (issuer: Entry, probe: Entry) => boolean
  readonly witnessOutcome: (e: Entry) => AnonWitnessOutcome
  readonly sealedBodies: (entries: readonly Entry[]) => readonly SealedBody[]
}

export interface AnonymousCarriers {
  /** Rules 1-5: `e` is an anonymous-session exchange. */
  readonly isAnonSession: (e: Entry) => boolean
  /** Rule 2: `e` is an anonymous-session issuer (the only exchanges whose `Set-Cookie` mints anonymous sessions). */
  readonly isIssuer: (e: Entry) => boolean
  /** Rule 4: body keys of the anonymous-session `e` that are form synchronizers. */
  readonly synchronizerKeys: (e: Entry) => ReadonlySet<string>
  /** ABN R6: the lower-cased header `hostMirrorHeader` proves a copy of one non-vault jar cookie of `e`, else null. */
  readonly mirrorHeader: (e: Entry) => string | null
  /** Rule 8 against the sibling `guard`; `authenticated2xx` = a wire-authenticated, non-soft-denied 2xx exchange. */
  readonly sessionStaysAnonymous: (
    e: Entry,
    guard: Entry,
    authenticated2xx: (a: Entry) => boolean,
  ) => boolean
}

const NONE: ReadonlySet<string> = new Set()
/** RFC 9110 safe, body-less read methods (the issuer shape and the rule-8 repeated read). */
const isSafeMethod = (e: Entry): boolean => {
  const m = e.step.method.toUpperCase()
  return m === 'GET' || m === 'HEAD'
}
export const isCookie = (h: [string, string]): boolean => h[0].trim().toLowerCase() === 'cookie'
/** RFC 6265 `Expires` IMF-fixdate attribute: its comma never folds a `Set-Cookie` line. */
const IMF_EXPIRES_RE = // @syntactic-regex: IMF-fixdate grammar
  /;\s*expires\s*=\s*[A-Za-z]{3},\s*\d{1,2}[ -][A-Za-z]{3}[ -]\d{2,4}\s+\d{2}:\d{2}:\d{2}\s*GMT/gi

/** Origin key of an exchange (trailing slashes and case aside). */
export const originKeyOf = (e: Entry): string =>
  // @syntactic-regex: trailing URL path slashes
  (e.origin ?? e.step.origin ?? '').trim().replace(/\/+$/, '').toLowerCase()
const pairKey = (name: string, value: string): string => `${name}\u0000${value}`

const headerValues = (h: Record<string, string> | null | undefined, name: string): string[] =>
  Object.entries(h ?? {}).flatMap(([k, v]) => (k.trim().toLowerCase() === name ? [String(v)] : []))

const splitPair = (raw: string): [string, string] | null => {
  const eq = raw.indexOf('='),
    name = raw.slice(0, Math.max(eq, 0)).trim()
  return eq > 0 && name ? [name, raw.slice(eq + 1).trim()] : null
}

/** Every `Cookie` pair of the request; null when any pair is malformed or empty-valued. */
export function requestCookiePairs(step: ImpactStep): Array<[string, string]> | null {
  const out: Array<[string, string]> = []
  for (const raw of headerValues(step.requestHeaders, 'cookie'))
    for (const part of raw.split(';')) {
      const p = splitPair(part)
      if (!p || !p[1]) return null
      out.push(p)
    }
  return out
}

/** One cookie per `Set-Cookie` line (`name=value` before the first `;`); null on a folded or malformed line. */
function setCookiePairs(step: ImpactStep): Array<[string, string]> | null {
  const out: Array<[string, string]> = []
  for (const line of headerValues(step.responseHeaders, 'set-cookie').flatMap(v => v.split('\n'))) {
    if (!line.trim()) continue
    const p = splitPair(line.split(';', 1)[0]!)
    // @syntactic-regex: RFC 6265 folded Set-Cookie comma outside an IMF-fixdate
    if (!p || line.replace(IMF_EXPIRES_RE, '').includes(',')) return null
    out.push(p)
  }
  return out
}

/** `type="hidden"` `<input>` `[name, value]` pairs of an HTML body (first attribute occurrence wins, as in HTML). */
function hiddenInputs(body: string): Array<[string, string]> {
  const out: Array<[string, string]> = []
  // @syntactic-regex: HTML `<input>` start tag
  for (const [tag] of body.matchAll(/<input\b[^>]*>/gi)) {
    const attrs = new Map<string, string>()
    for (const m of tag.matchAll(
      // @syntactic-regex: HTML attribute name / quoted or unquoted value grammar
      /([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g,
    )) {
      const k = m[1]!.toLowerCase()
      if (!attrs.has(k)) attrs.set(k, m[2] ?? m[3] ?? m[4] ?? '')
    }
    const name = attrs.get('name'),
      value = attrs.get('value')
    if (attrs.get('type')?.toLowerCase() === 'hidden' && name && value) out.push([name, value])
  }
  return out
}

/**
 * `k=v&...` form fields, or multipart parts (any `Content-Disposition` line: quoted, unquoted or RFC 5987 `name*=`;
 * value null unless its single-line body is isolated). Over-parsing only adds keys (fail closed).
 */
export function formBodyFields(body: string): BodyField[] {
  const t = body.trim()
  // @syntactic-regex: RFC 7578 multipart part header
  if (!/content-disposition\s*:/i.test(body))
    // @syntactic-regex: a JSON object / array body opener
    return !/^[{[]/.test(t) && t.includes('=') ? [...new URLSearchParams(t)] : []
  // @syntactic-regex: RFC 7578 / RFC 5987 Content-Disposition `name` parameter
  return [...body.matchAll(/\bname\*?=(?:"([^"]*)"|([^;\s"]+))/gi)].map((m): BodyField => {
    const rest = body.slice(m.index + m[0].length)
    // @syntactic-regex: RFC 7578 part headers, blank line, single-line body, boundary
    const v = /^[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n([^\r\n]*)\r?\n--/.exec(rest)
    return [m[1] ?? m[2]!, v ? v[1]! : null]
  })
}

export const UNOBSERVED_BODY: SealedBody = Object.freeze({ kind: 'unobserved' })
const isBodyless = (b: SealedBody): boolean =>
  b.kind === 'none' || (b.kind === 'text' && b.text === '')
/** Both bodies observed and equal (none sent on both sides, or the same raw text). */
const sameBody = (a: SealedBody, b: SealedBody): boolean =>
  a.kind !== 'unobserved' &&
  b.kind !== 'unobserved' &&
  isBodyless(a) === isBodyless(b) &&
  (a.kind === 'none' || b.kind === 'none' || a.text === b.text)

/**
 * Every escaped JSON string literal of `text`, decoded (repeated keys kept). R3-05 review: raw wire text alone misses
 * a value the request sent JSON-escaped (a `\u` escape, `\/`), which a decoding server reads as that very value.
 */
function decodedJsonStrings(text: string): string[] {
  const out: string[] = []
  for (let i = text.indexOf('"'); i >= 0; i = text.indexOf('"', i + 1)) {
    let j = i + 1
    while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
    if (j >= text.length) break
    const literal = text.slice(i, j + 1)
    if (literal.includes('\\')) {
      try {
        const v: unknown = JSON.parse(literal)
        if (typeof v === 'string') out.push(v)
      } catch (err) {
        if (!(err instanceof SyntaxError)) throw err
      }
    }
    i = j
  }
  return out
}

/** Target, header values and body text; `null` = the body is unobserved, so the plane may carry any value. */
const requestPlane = (s: ImpactStep, body: SealedBody): string | null =>
  body.kind === 'unobserved'
    ? null
    : [
        s.pathAndQuery ?? s.route ?? '',
        ...Object.values(s.requestHeaders ?? {}).map(String),
        ...(body.kind === 'text' ? [body.text, ...decodedJsonStrings(body.text)] : ['']),
      ].join('\n')
/** `v` may appear in the (joined) planes: any unobserved plane may carry it. */
const planesCarry = (planes: readonly (string | null)[], v: string): boolean =>
  planes.includes(null) || planes.join('\n').includes(v)

interface Walk {
  readonly anon: ReadonlySet<Entry>
  readonly sync: ReadonlyMap<Entry, ReadonlySet<string>>
}
interface Ctx {
  readonly entries: readonly Entry[]
  readonly rules: AnonCarrierRules
  readonly planes: readonly (string | null)[]
  /** Static rule-2 issuer shape (the walk still requires each issuer to be an anonymous-session exchange). */
  readonly issuer: readonly boolean[]
  readonly probeAt: number
}

/** Rules 3-4: one host-order walk over the candidate `pool`. */
function walk(c: Ctx, pool: ReadonlySet<Entry>): Walk {
  const minted = new Set<string>(),
    served = new Set<string>(),
    anon = new Set<Entry>(),
    sync = new Map<Entry, ReadonlySet<string>>()
  const sentElsewhere = (v: string): boolean =>
    c.planes.some((p, j) => j < c.probeAt && !c.issuer[j] && planesCarry([p], v))
  c.entries.forEach((e, i) => {
    const o = originKeyOf(e),
      cookies = requestCookiePairs(e.step)
    const anonCookie = ([n, v]: [string, string]): boolean =>
      minted.has(pairKey(o, pairKey(n, v))) && !sentElsewhere(v)
    if (!pool.has(e) || !o || !cookies?.every(anonCookie)) return
    const fields = c.rules.bodyFields(e.step)
    const hidden = ([k, v]: BodyField): boolean =>
      v !== null && served.has(pairKey(o, pairKey(k, v)))
    const exempt = new Set(
      fields
        .filter(hidden)
        .flatMap(([k]) => (fields.every(f => f[0] !== k || hidden(f)) ? [k] : [])),
    )
    if (c.rules.lifecycle(e.step, exempt)) return
    anon.add(e)
    sync.set(e, exempt)
    const issues = c.issuer[i] === true
    if (!issues && i !== c.probeAt) return
    // Rule 8 judges what the anonymous-session probe itself mints: later carriers continue its session (never a taint).
    const earlier = c.planes.slice(0, issues ? i : i + 1)
    for (const [n, v] of setCookiePairs(e.step) ?? [])
      if (v && !planesCarry(earlier, v)) minted.add(pairKey(o, pairKey(n, v)))
    if (!issues) return
    for (const [n, v] of hiddenInputs(e.step.body ?? '')) served.add(pairKey(o, pairKey(n, v)))
  })
  return { anon, sync }
}

/**
 * Rule 8 quiet window: a request that provably did not commit, or a safe-method read repeating a request the same actor
 * sent in `prior` (R3-05 review: a state-changing GET such as a revoke link by code is method-safe yet commits).
 */
const settledRead = (x: Entry, prior: readonly Entry[], c: Same): boolean =>
  c.rules.witnessOutcome(x) !== 'other' ||
  (isSafeMethod(x) &&
    prior.some(p => p.step.actor.handle === x.step.actor.handle && sameRequest(p, x, c)))
/**
 * Cookie names of `e` with multiplicity: its `Cookie` pairs (legacy plaintext), else, when that header is stripped or
 * unparseable, its broker custody cookie atoms (one per pre-redaction pair); null when neither plane reads.
 */
function cookieNamesOf(e: Entry): string[] | null {
  const pairs = requestCookiePairs(e.step)
  if (pairs && pairs.length > 0) return pairs.map(([n]) => n)
  const atoms = e.wireAuthCustody?.wireCredentialAtoms
  return atoms ? atoms.flatMap(a => (a.carrier === 'cookie' ? [a.name] : [])) : null
}
/** Rule 8: every cookie name the witness `w` sends is one the authenticated replay `a` sends too. */
const cookieNamesWithin = (w: Entry, a: Entry): boolean => {
  const names = new Set(cookieNamesOf(a) ?? [])
  return (requestCookiePairs(w.step) ?? []).every(([n]) => names.has(n))
}
/** RFC 9110 credentials fields (§11.6.2, §11.7.2): never a double-submit synchronizer, whatever value they carry. */
const isRfcCredentialsField = (name: string): boolean =>
  name === 'authorization' || name === 'proxy-authorization'
const lowerName = (n: string): string => n.trim().toLowerCase()
/** A host scrub placeholder (`[redacted]`, `[redacted:...]`): an opaque value, never compared as plaintext. */
const isRedacted = (v: string): boolean => lowerName(v).startsWith('[redacted')
/** The broker's scrub of the anti-forgery header it injected itself (`scrubOutboundRequestPlane`). */
const INJECTED_HEADER_SCRUB = '[redacted]'
/** RFC 6265 §5.2.6 `HttpOnly` attribute on one `Set-Cookie` line (attribute names after the first `;`). */
const isHttpOnlyLine = (line: string): boolean =>
  line
    .split(';')
    .slice(1)
    .some(a => lowerName(a.split('=', 1)[0]!) === 'httponly')

/** ABN R6: a host-bound anti-forgery header of an exchange and the one jar cookie it copies. */
interface HostMirror {
  readonly header: string
  readonly cookie: string
}
/**
 * ABN R6 (wordlist-free): the anti-forgery header of `e` copies exactly one non-vault, script-readable jar cookie `N`,
 * read from the sealed broker binding (`csrfWireBinding`, stamped before redaction), never from names: the binder
 * injected the header itself and stamped `N`; the header is no `Cookie` / RFC 9110 credentials field and is sent once,
 * non-empty; `N` is sent exactly once on every plane that reads (the `Cookie` pairs, the custody atoms), and the
 * `Cookie` pairs read whenever the header is present; both values are equal when neither is redacted; `N` is no vault
 * cookie on the wire; and an `earlier` same-origin response issued `N`, never `HttpOnly` (a folded line naming `N`
 * fails closed).
 */
function hostMirrorHeader(e: Entry, earlier: readonly Entry[]): HostMirror | null {
  const b = e.csrfWireBinding,
    n = b?.mirroredCookie,
    header = lowerName(b?.headerName ?? '')
  if (!n || !header || header === 'cookie' || isRfcCredentialsField(header)) return null
  const sent = headerValues(e.step.requestHeaders, header),
    hv = sent[0]?.trim() ?? ''
  if (sent.length !== 1 || !hv) return null
  const named = (requestCookiePairs(e.step) ?? []).filter(([k]) => k === n)
  const atoms = e.wireAuthCustody?.wireCredentialAtoms.filter(a => a.carrier === 'cookie')
  if (headerValues(e.step.requestHeaders, 'cookie').length > 0 ? named.length !== 1 : !atoms)
    return null
  if (atoms && atoms.filter(a => a.name === n).length !== 1) return null
  const cv = named[0]?.[1]
  if (cv !== undefined && !isRedacted(cv) && !isRedacted(hv) && cv !== hv) return null
  if (e.wireCredentialProvenance?.vaultCookieNames.includes(n)) return null
  const o = originKeyOf(e)
  const lines = earlier
    .filter(x => originKeyOf(x) === o)
    .flatMap(x => headerValues(x.step.responseHeaders, 'set-cookie').flatMap(v => v.split('\n')))
  const issued = lines.filter(l => splitPair(l.split(';', 1)[0]!)?.[0] === n)
  // @syntactic-regex: RFC 6265 folded Set-Cookie comma outside an IMF-fixdate
  const folded = lines.some(l => l.includes(n) && l.replace(IMF_EXPIRES_RE, '').includes(','))
  return issued.length > 0 && !folded && !issued.some(isHttpOnlyLine) ? { header, cookie: n } : null
}
/**
 * ABN R6: the host scrub fact (`requestPlaneVaultScrubbed`) and the received text cover the carriers `bare` sets aside
 * (the broker redacts its injected header to `[redacted]` and each jar token to a value-unique digest placeholder).
 * Only beside a host mirror, and only when every set-aside value is plaintext or one of those two host forms (a digest
 * placeholder stays value-unique, so rule 3 still compares it exactly), the fact is re-derived by the credentialless
 * predicate over every other plane (path, other headers, sealed body, received text minus those exact values).
 */
function setAsideScrub(
  e: Entry,
  setAside: readonly [string, string][],
  mirror: HostMirror | null,
): Pick<Entry, 'requestPlaneVaultScrubbed' | 'carrierText'> {
  const hostForm = (h: [string, string]): boolean => {
    const v = String(h[1]).trim()
    if (!isCookie(h))
      return !isRedacted(v) || v === INJECTED_HEADER_SCRUB || isHostCsrfScrubDigest(v)
    return v.split(';').every(part => {
      const p = splitPair(part)
      return !!p && !isRedacted(p[0]) && (!isRedacted(p[1]) || isHostCsrfScrubDigest(p[1]))
    })
  }
  if (!mirror || !setAside.every(hostForm)) return {}
  let text = e.carrierText
  for (const [, v] of setAside) text = text?.split(String(v)).join('')
  return { requestPlaneVaultScrubbed: undefined, carrierText: text }
}
/**
 * Rule 8 (ABN R6): the body fields the CSRF binder attached to `a` on the wire (absent from the recorded caller body):
 * no same-form companion (a wire body the recorded one never shows), and every carrier field also rides on `w` (its
 * own binder carrier or its recorded body).
 */
const binderBodyWithin = (a: Entry, w: Entry, rules: AnonCarrierRules): boolean => {
  const fields = a.csrfWireBinding?.bodyFields ?? []
  const onW = new Set([
    ...(w.csrfWireBinding?.bodyFields ?? []).flatMap(f => (f.kind === 'carrier' ? [f.name] : [])),
    ...rules.bodyFields(w.step).map(([k]) => k),
  ])
  return fields.every(f => f.kind === 'carrier' && onW.has(f.name))
}
/**
 * Rule 8 (ABN R5): a non-`Cookie`, non-transport header of `a` is a double-submit synchronizer iff it is sent once
 * with a non-empty value, is no RFC 9110 credentials field, and its value is that of exactly ONE cookie `N` of `a`'s
 * distinct-name jar, where `N` is a name the anonymous probe already sent and its response did not re-set
 * (`anonNames`), and `a` also sends another cookie: its value is a copy of an anonymous-jar cookie, never a second
 * credential. Header custody (a vault / caller header) is judged by the caller from the wire provenance.
 */
const doubleSubmitSync = (
  a: Entry,
  anonNames: ReadonlySet<string>,
): ((h: [string, string]) => boolean) => {
  const pairs = requestCookiePairs(a.step) ?? []
  if (new Set(pairs.map(([n]) => n)).size !== pairs.length) return () => false
  return ([h, raw]) => {
    const name = h.trim().toLowerCase(),
      v = String(raw).trim(),
      mirrored = pairs.filter(([, cv]) => cv === v)
    return (
      !!v &&
      !isRfcCredentialsField(name) &&
      headerValues(a.step.requestHeaders, name).length === 1 &&
      mirrored.length === 1 &&
      anonNames.has(mirrored[0]![0]) &&
      pairs.some(([n]) => n !== mirrored[0]![0])
    )
  }
}
/**
 * Rule 8: `a` sends a well-formed, non-empty `Cookie` (its names read from broker custody atoms when the header is
 * stripped) and can authenticate only through it: every other credential header on the request or the wire is absent,
 * bar a double-submit synchronizer the host bound itself that is no vault or caller header: a plaintext copy
 * (`doubleSubmitSync`, named on the wire beside a `csrf_bind` source) or, ABN R6, the sealed `hostMirrorHeader` of a
 * name the probe sent and did not re-set, beside another cookie.
 */
const cookieOnlyCarrier = (
  a: Entry,
  rules: AnonCarrierRules,
  anonNames: ReadonlySet<string>,
  mirror: HostMirror | null,
): boolean => {
  const wire = a.wireCredentialProvenance,
    names = cookieNamesOf(a)
  if (!wire || !names || names.length === 0) return false
  const isSync = doubleSubmitSync(a, anonNames)
  const lower = lowerName
  const bound = new Set(wire.sources.includes('csrf_bind') ? wire.headerNames.map(lower) : [])
  // ABN R6: a host-mirrored header copying a name the probe sent and did not re-set, beside another cookie.
  const hostSync =
    mirror && anonNames.has(mirror.cookie) && names.some(n => n !== mirror.cookie)
      ? [mirror.header]
      : []
  const syncNames = new Set([
    ...hostSync,
    ...Object.entries(a.step.requestHeaders ?? {}).flatMap(h =>
      !isCookie(h) && !rules.transportHeader(h) && bound.has(lower(h[0])) && isSync(h)
        ? [lower(h[0])]
        : [],
    ),
  ])
  const cookieName = (n: string): boolean => lower(n) === 'cookie'
  return (
    [...wire.vaultHeaderNames, ...wire.callerAuthHeaderNames].every(cookieName) &&
    wire.headerNames.every(n => cookieName(n) || syncNames.has(lower(n))) &&
    Object.entries(a.step.requestHeaders ?? {}).every(
      h => isCookie(h) || rules.transportHeader(h) || syncNames.has(lower(h[0])),
    )
  )
}
/** What `sameRequest` reads: the rules' bound target selection and each entry's sealed request body. */
interface Same {
  readonly rules: AnonCarrierRules
  readonly bodyOf: (e: Entry) => SealedBody
}
/** Same origin, method, exact target and decoded operation (`sameTarget`), and the same sealed request body. */
const sameRequest = (a: Entry, b: Entry, c: Same): boolean =>
  sameBody(c.bodyOf(a), c.bodyOf(b)) && c.rules.sameTarget(a, b)

/** Rules 1-8 over every host-recorded exchange of the attempt (host order), relative to the anonymous `probe`. */
export function anonymousCarriers(
  entries: readonly Entry[],
  probe: Entry,
  rules: AnonCarrierRules,
): AnonymousCarriers {
  const mirrorOf = (e: Entry): HostMirror | null =>
    hostMirrorHeader(e, entries.slice(0, Math.max(entries.indexOf(e), 0)))
  const bare = (e: Entry): boolean => {
    const headers = Object.entries(e.step.requestHeaders ?? {}),
      actor = e.step.actor,
      mirror = mirrorOf(e)
    // ABN R6: a host-mirrored anti-forgery header carries only a copy of one jar cookie: set aside with `Cookie` (rule 3
    // still proves every cookie, the copied one included, minted to an anonymous session).
    const setAside = (h: [string, string]): boolean =>
      isCookie(h) || (mirror !== null && lowerName(h[0]) === mirror.header)
    // The fact log labels an actor-less exchange `cookie` from its Cookie header alone: set both aside together.
    const auth = actor.auth === 'cookie' && headers.some(isCookie) ? 'unknown' : actor.auth
    const requestHeaders = Object.fromEntries(headers.filter(h => !setAside(h)))
    return (
      rules.anonymousHandle(actor.handle) &&
      !(e.step.pathAndQuery ?? e.step.route ?? '').includes('?') &&
      !(e.origin ?? e.step.origin ?? '').includes('@') &&
      headers.every(h => setAside(h) || rules.transportHeader(h)) &&
      rules.credentialless({
        ...e,
        ...setAsideScrub(e, headers.filter(setAside), mirror),
        step: { ...e.step, requestHeaders, actor: { ...actor, auth } },
      })
    )
  }
  const bodies = rules.sealedBodies(entries)
  const bodyByEntry = new Map(entries.map((e, i) => [e, bodies[i] ?? UNOBSERVED_BODY]))
  const same: Same = { rules, bodyOf: e => bodyByEntry.get(e) ?? UNOBSERVED_BODY }
  const c: Ctx = {
    entries,
    rules,
    planes: entries.map((e, i) => requestPlane(e.step, bodies[i] ?? UNOBSERVED_BODY)),
    issuer: entries.map(
      (e, i) =>
        e !== probe &&
        isSafeMethod(e) &&
        rules.wire2xx(e.step.status) &&
        isBodyless(bodies[i] ?? UNOBSERVED_BODY) &&
        bare(e) &&
        rules.issuesForProbe(e, probe),
    ),
    probeAt: entries.indexOf(probe),
  }
  let w = walk(c, new Set(entries.filter(bare)))
  for (;;) {
    const taint = entries.flatMap((e, i) =>
      w.anon.has(e) ? [] : [c.planes[i]!, ...headerValues(e.step.responseHeaders, 'set-cookie')],
    )
    const carried = (e: Entry): string[] => {
      const keys = w.sync.get(e) ?? NONE
      return [
        ...(requestCookiePairs(e.step) ?? []).map(([, v]) => v),
        ...rules.bodyFields(e.step).flatMap(([k, v]) => (v !== null && keys.has(k) ? [v] : [])),
      ]
    }
    const kept = new Set([...w.anon].filter(e => !carried(e).some(v => planesCarry(taint, v))))
    if (kept.size === w.anon.size) break
    w = walk(c, kept)
  }
  const final = w
  return {
    isAnonSession: e => final.anon.has(e),
    isIssuer: e => final.anon.has(e) && c.issuer[entries.indexOf(e)] === true,
    synchronizerKeys: e => final.sync.get(e) ?? NONE,
    mirrorHeader: e => mirrorOf(e)?.header ?? null,
    sessionStaysAnonymous: (e, guard, authenticated2xx) => {
      const sent = requestCookiePairs(e.step),
        set = setCookiePairs(e.step),
        at = entries.indexOf(e)
      const session = new Map(sent ?? [])
      if (!final.anon.has(e) || at < 0 || !sent || !set || session.size !== sent.length)
        return false
      // A freshly minted name joins the session: the witness must then carry it, and its 401 judge it too.
      for (const [n, v] of set) {
        if (!v) return false
        session.set(n, v)
      }
      // Rule 8 (ABN R5): only a name the probe sent and did not re-set may back a double-submit synchronizer.
      const reset = new Set(set.map(([n]) => n))
      const anonNames = new Set(sent.flatMap(([n]) => (reset.has(n) ? [] : [n])))
      const values = [...sent.map(([, v]) => v), ...session.values()]
      const wAt = entries.findIndex(
        (_, j) => j > at && values.some(v => planesCarry([c.planes[j]!], v)),
      )
      const w = wAt < 0 ? undefined : entries[wAt]
      const pairs = w ? requestCookiePairs(w.step) : null
      // A quiet-window read repeats one sent before any anonymous session existed (never a fresh side-channel GET).
      // R3-05 review: the session is born by an issuer strictly before the probe (none: -1, rejected); a probe that
      // mints its own session (first issuer later) would anchor `prior` past the window, where each read repeats itself.
      const born = entries
        .slice(0, at)
        .findIndex((x, i) => final.anon.has(x) && c.issuer[i] === true)
      const prior = born < 0 ? [] : entries.slice(0, born)
      // R3-05 review: a one-shot side-channel sign-in the probe consumes leaves no post-probe trace, so the window
      // from the first issuer to the probe is quiet too, bar anonymous-session issuers and the probe's own operation.
      const bornQuiet = entries
        .slice(born + 1, at)
        .every(
          (x, k) =>
            settledRead(x, prior, same) ||
            (c.issuer[born + 1 + k] === true && final.anon.has(x)) ||
            rules.sameTarget(x, e),
        )
      return (
        !!w &&
        !!pairs &&
        born >= 0 &&
        bornQuiet &&
        entries.slice(at + 1, wAt).every(x => settledRead(x, prior, same)) &&
        pairs.length === session.size &&
        new Set(pairs.map(([n]) => n)).size === pairs.length &&
        pairs.every(([n, v]) => session.get(n) === v) &&
        bare(w) &&
        rules.witnessOutcome(w) === 'unauthenticated' &&
        sameRequest(w, guard, same) &&
        entries.some(
          a =>
            a !== w &&
            sameRequest(a, w, same) &&
            cookieNamesWithin(w, a) &&
            cookieOnlyCarrier(a, rules, anonNames, mirrorOf(a)) &&
            binderBodyWithin(a, w, rules) &&
            authenticated2xx(a),
        )
      )
    },
  }
}

/*
 * Missing-authentication vocabulary and pure leaf helpers (formerly `missing-authentication-helpers.ts`, moved
 * verbatim): SCC-free, shared by `causal/anon-create-entitlement.ts`, `causal/anon-mutation-entitlement.ts`,
 * `causal/anon-read-entitlement.ts` and `missing-authentication-lifecycle.ts`.
 */
/** Exact taxonomy label (`finding-narrative.ts` `UNAUTHENTICATED_PROOF_VULN_CLASS`); no CWE-token sniffing. */
export const MISSING_AUTHENTICATION_LABEL = 'missing_authentication'
export const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
/**
 * C101 M3: RFC 9110 method semantics of an existing-entity mutation: replace / modify (`update`) or remove (`delete`).
 * A create or append (`POST`) is neither. Shared by this differential (which leaves them to the causal arm) and
 * `causal/anon-mutation-entitlement.ts` (rule a).
 */
export const ANON_MUTATION_METHODS: {
  readonly update: readonly string[]
  readonly delete: readonly string[]
} = Object.freeze({
  // @syntactic-regex: rfc (RFC 9110 §9.3.4 PUT / RFC 5789 PATCH method semantics, not a heuristic wordlist)
  update: Object.freeze(['PUT', 'PATCH']),
  // @syntactic-regex: rfc (RFC 9110 §9.3.5 DELETE method semantics)
  delete: Object.freeze(['DELETE']),
})
/** Credential material in an anonymous request body marks a credential-lifecycle exchange (login, MFA, token grant). */
export const CREDENTIAL_BODY_KEY_RE =
  /^(?:passw(?:or)?d|pass(?:code)?|pin|t?otp|(?:mfa|verification)[_-]?code|(?:client[_-]?)?secret)$/i
export const TOKEN_BODY_KEY_RE =
  /^(?:(?:access|refresh|id|auth|session|bearer)?[_-]?token|assertion|credentials?|(?:api|access)[_-]?key|apikey|auth(?:orization)?|jwt|sid|session[_-]?id)$/i
/** Session or credential material returned to the anonymous caller (the exchange minted a login). */
export const MINTED_CREDENTIAL_KEY_RE =
  /^(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|jwt|session|session[_-]?token|api[_-]?key|secret|bearer)$/i
export const VERSION_SEG_RE = /^v\d+$/i
/** W3C Trace Context value grammar: a transport header only while its value is a well-formed trace context. */
const TRACE_CONTEXT_VALUE_RE: ReadonlyMap<string, RegExp> = new Map([
  ['traceparent', /^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/],
  [
    'tracestate',
    /^(?:[a-z0-9][a-z0-9_*/@-]{0,255}=[\x21-\x2b\x2d-\x3c\x3e-\x7e]{1,256}(?:\s*,\s*(?=.)|$)){1,32}$/,
  ],
])
/**
 * Account enrollment / sign-in / recovery (token prefix) and health (exact) segments: anonymous writes there are by
 * design (an email-only signup or reset request mints a fresh id).
 */
const ACCOUNT_ENTRY_TOKEN_RE =
  /^(?:sign[-_]?(?:up|in|on)|log[-_]?(?:in|on)|regist|enrol|join|forg[eo]t|passw|recover|magic|verif|otp|activat)/
const HEALTH_SEG_RE = /^(?:health(?:z|check)?|heartbeat|livez|readyz|ping)$/
/** Raw segment (extension stripped), whole or split on `-_.` and camelCase (`user-signup`, `registerUser`). */
export const isAnonymousByDesignSegment = (raw: string): boolean => {
  const seg = raw.replace(/\.[A-Za-z0-9]+$/, '')
  const tokens = [seg, ...seg.split(/[-_.]|(?<=[a-z0-9])(?=[A-Z])/)].map(t => t.toLowerCase())
  return tokens.some(t => ACCOUNT_ENTRY_TOKEN_RE.test(t) || HEALTH_SEG_RE.test(t))
}
export type MissingAuthenticationRejectCode =
  | 'missing_arms'
  | 'probe_denied'
  | 'probe_not_anonymous'
  | 'control_not_authenticated'
  | 'non_mutating_method'
  | 'operation_mismatch'
  | 'credential_lifecycle'
  | 'no_persisted_resource'
  | 'mutation_not_persisted'
  | 'missing_non_public_premise'
  | 'publicness'
  | 'existing_entity_mutation'

export interface MissingAuthenticationAssessment {
  readonly confirmed: boolean
  readonly reason: string
  readonly rejectedBy: MissingAuthenticationRejectCode | null
  readonly evidence: Record<string, unknown>
}

export const isMissingAuthenticationLabel = (label: string | null | undefined): boolean =>
  typeof label === 'string' && label.trim().toLowerCase() === MISSING_AUTHENTICATION_LABEL

export const pathOf = (raw: string | undefined): string =>
  (raw ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '').toLowerCase() || '/'
export const routeOf = (step: ImpactStep): string => pathOf(step.pathAndQuery ?? step.route)
export const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)
export const parentOf = (path: string): string =>
  path.slice(0, Math.max(0, path.lastIndexOf('/'))) || '/'

/**
 * QA-4C9322568 n10: `(keyPath, key, scalar)` leaves of a JSON value under an object key (lists included, booleans
 * dropped), or `null` when the registered bounded walk is exhausted: a veto reads `null` as present, a witness as absent.
 */
export function jsonLeaves(value: unknown): Array<[string, string, string]> | null {
  const walk = collectJsonLeavesBounded(value)
  if (walk.kind === 'exhausted') return null
  return walk.value.flatMap(l =>
    l.key === '' || typeof l.value === 'boolean' ? [] : [[l.path, l.key, String(l.value)]],
  )
}

/** `value` occurs in `text` as a whole token (not inside a longer identifier such as `doc_12` for `doc_1`). */
export function containsToken(text: string, value: string): boolean {
  const isIdChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_-]/.test(c)
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    if (!isIdChar(text[at - 1]) && !isIdChar(text[at + value.length])) return true
  }
  return false
}

/**
 * C70-W1C structural vetoes beside `isSoftDenied` (strictly additive). `fold`: the shared protocol fold reads the 2xx
 * as a non-success (`ok:false` / `success:false` / error envelope / code-table denial). `skeleton`: the probe's
 * collapsed response structure does not contain the control's (`structureContained`; a soft-200 login wall of any
 * locale). Evidence attribution only: every veto rejects as `probe_denied`.
 */
export type ProbeDeniedBy = 'status' | 'fold' | 'skeleton' | 'soft_denied_legacy'

/** Credential-bearing parts of a header value: the whole value, the token after an auth scheme, cookie pair values. */
export const credentialParts = (v: string): string[] =>
  [v, v.replace(/^\S+\s+/, ''), ...v.split(';').map(p => p.split('=').slice(1).join('=').trim())]
    .map(p => p.trim())
    .filter(p => p.length >= 8)

/** A trace-context header whose value breaks the W3C grammar is not transport (it may carry a credential). */
export const malformedTrace = ([k, v]: [string, string]): boolean =>
  TRACE_CONTEXT_VALUE_RE.get(k.trim().toLowerCase())?.test(String(v).trim()) === false

export const operationOf = (e: AnonCarrierEntry) => ({
  origin: e.origin ?? e.step.origin ?? null,
  step: e.step,
})
export const pathKeyOf = (e: AnonCarrierEntry): string =>
  // @syntactic-regex: trailing URL path slashes
  (e.step.pathAndQuery ?? '').replace(/\/+$/, '')

export function reject(
  code: MissingAuthenticationRejectCode,
  reason: string,
  evidence: Record<string, unknown>,
): MissingAuthenticationAssessment {
  return {
    confirmed: false,
    rejectedBy: code,
    reason: `missing_authentication rejected (${code}): ${reason}`,
    evidence: { ...evidence, rejectedBy: code },
  }
}

/** No dot segment, `%`-escape or backslash: the server may resolve such a path outside the recorded namespace. */
export const isPlainPath = (p: string): boolean =>
  !p.includes('%') && !p.includes('\\') && !segmentsOf(p).some(s => s === '.' || s === '..')

/** Rotating transport headers that never select a handler (trace ids, nonces, body length). */
export const VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  'content-length',
  'traceparent',
  'tracestate',
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
])
