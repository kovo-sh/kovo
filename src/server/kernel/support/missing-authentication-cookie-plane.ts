/**
 * Cookie-plane codec for the `missing_authentication` anon-carrier rules (`missing-authentication-anon-carriers.ts`).
 *
 * An exchange's `Cookie` pairs reach the kernel on exactly one of two host planes: the recorded request headers
 * (plaintext, or value-unique host scrub placeholders: the retest seam), or, when the live egress records only the
 * caller's own headers and strips the broker-injected `Cookie`, the broker's pre-redaction wire-auth custody atoms (one
 * per pair, names plus run-scoped HMACs: the live seam). `cookieViewOf` reads the one plane that holds them, fail
 * closed when both planes read and disagree on the names. A plaintext value and an HMAC never compare: a value known on
 * one plane only is treated as possibly riding on any exchange whose cookies sit on the other plane
 * (`requestMayCarry` / `responseMayMint`). Residual, by construction of the HMAC plane: a cookie value a client copied
 * into a request BODY is invisible to an HMAC; Rule 8's quiet windows require every such exchange around the probe to
 * be settled.
 *
 * ABN R6 / R7 `hostMirrorHeader`: the sealed broker CSRF binding (`csrfWireBinding`, stamped before redaction) proves
 * an anti-forgery header copies one non-vault, script-readable jar cookie; on the live seam the header itself is absent
 * from the recorded request headers, and the binding stands on the broker's wire names instead (see there).
 * Pure and synchronous: no I/O, clocks, randomness or module-level mutable state.
 */
import type {
  HostWireAuthCustody,
  WireCredentialProvenance,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  carrierBodyMayCarry,
  type BinaryUploadCanariesCarried,
  type CarrierBody,
} from './missing-authentication-binary-upload.ts'

/** The transcript entry fields this codec reads (structurally an `AnonCarrierEntry`). */
interface CookiePlaneEntry {
  readonly origin?: string
  readonly step: ImpactStep
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  readonly wireAuthCustody?: Readonly<HostWireAuthCustody>
  readonly csrfWireBinding?: Readonly<WireCsrfBinding>
  /** c60-a1: host attestation of the request's hashed binary upload bytes (`binaryUploadMayCarry`). */
  readonly binaryUploadCanariesCarried?: BinaryUploadCanariesCarried
}
type Entry = CookiePlaneEntry

/** RFC 6265 `Expires` IMF-fixdate attribute: its comma never folds a `Set-Cookie` line. */
const IMF_EXPIRES_RE = // @syntactic-regex: IMF-fixdate grammar
  /;\s*expires\s*=\s*[A-Za-z]{3},\s*\d{1,2}[ -][A-Za-z]{3}[ -]\d{2,4}\s+\d{2}:\d{2}:\d{2}\s*GMT/gi

/** Origin key of an exchange (trailing slashes and case aside). */
export const originKeyOf = (e: Entry): string =>
  // @syntactic-regex: trailing URL path slashes
  (e.origin ?? e.step.origin ?? '').trim().replace(/\/+$/, '').toLowerCase()

const headerValues = (h: Record<string, string> | null | undefined, name: string): string[] =>
  Object.entries(h ?? {}).flatMap(([k, v]) => (k.trim().toLowerCase() === name ? [String(v)] : []))

export const splitPair = (raw: string): [string, string] | null => {
  const eq = raw.indexOf('='),
    name = raw.slice(0, Math.max(eq, 0)).trim()
  return eq > 0 && name ? [name, raw.slice(eq + 1).trim()] : null
}

/** Every `Cookie` pair of the request; null when any pair is malformed or empty-valued. */
function requestCookiePairs(step: ImpactStep): Array<[string, string]> | null {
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

export const lowerName = (n: string): string => n.trim().toLowerCase()
/** A host scrub placeholder (`[redacted]`, `[redacted:...]`): an opaque value, never compared as plaintext. */
export const isRedacted = (v: string): boolean => lowerName(v).startsWith('[redacted')
/** RFC 9110 credentials fields (§11.6.2, §11.7.2): never a double-submit synchronizer, whatever value they carry. */
const isRfcCredentialsField = (name: string): boolean =>
  name === 'authorization' || name === 'proxy-authorization'
/** RFC 6265 §5.2.6 `HttpOnly` attribute on one `Set-Cookie` line (attribute names after the first `;`). */
const isHttpOnlyLine = (line: string): boolean =>
  line
    .split(';')
    .slice(1)
    .some(a => lowerName(a.split('=', 1)[0]!) === 'httponly')

/**
 * The `Cookie` pairs of one request on the one plane that reads them: `plain` (recorded `Cookie` header values) or
 * `atoms` (broker custody: each pair's value is its run-scoped HMAC). Pair order and multiplicity are kept.
 */
export type CookieView =
  | { readonly kind: 'plain'; readonly pairs: readonly (readonly [string, string])[] }
  | { readonly kind: 'atoms'; readonly pairs: readonly (readonly [string, string])[] }
export type CookiePlane = CookieView['kind']

const cookieAtoms = (e: Entry): Array<[string, string]> | null =>
  e.wireAuthCustody?.wireCredentialAtoms.flatMap((a): Array<[string, string]> =>
    a.carrier === 'cookie' ? [[a.name, a.valueHmac]] : [],
  ) ?? null
const sortedNames = (pairs: readonly (readonly [string, string])[]): string =>
  JSON.stringify(pairs.map(([n]) => n).sort())

/**
 * The recorded `Cookie` header when present (null when malformed, or when broker custody also reads and names other
 * pairs: one plane hides cookies the other sends); else the custody cookie atoms; else no cookie at all.
 */
export function cookieViewOf(e: Entry): CookieView | null {
  const atoms = cookieAtoms(e)
  if (headerValues(e.step.requestHeaders, 'cookie').length > 0) {
    const pairs = requestCookiePairs(e.step)
    return pairs && (!atoms || sortedNames(atoms) === sortedNames(pairs))
      ? { kind: 'plain', pairs }
      : null
  }
  return atoms ? { kind: 'atoms', pairs: atoms } : { kind: 'plain', pairs: [] }
}

/**
 * ABN R8: `e` sends a cookie on the broker custody plane (an outgoing custody cookie atom). The live egress strips the
 * broker-injected `Cookie`, so the shared credentialless predicate cannot see it: such an exchange is credential-free
 * only as a proven anonymous session (rules 1-5), exactly as a recorded `Cookie` header is on the retest seam.
 */
export const sendsCustodyCookie = (e: Entry): boolean => (cookieAtoms(e)?.length ?? 0) > 0

/**
 * ABN R8: Rule 8 must witness `e`'s post-exchange session: it sends or is served a cookie on either plane (a recorded
 * `Cookie` / `Set-Cookie` header, a custody cookie atom or any custody `Set-Cookie` transition), or its cookie view is
 * unreadable (malformed, or the two planes disagree: fail closed).
 */
export function carriesSession(e: Entry): boolean {
  const view = cookieViewOf(e)
  return (
    !view ||
    view.pairs.length > 0 ||
    headerValues(e.step.requestHeaders, 'cookie').length > 0 ||
    headerValues(e.step.responseHeaders, 'set-cookie').length > 0 ||
    sendsCustodyCookie(e) ||
    (e.wireAuthCustody?.setCookieTransitions.length ?? 0) > 0
  )
}

/**
 * The cookie value `v` (plaintext on `plane: 'plain'`, an HMAC on `plane: 'atoms'`) may ride on the request of `e`,
 * whose joined request plane is `sent` (unobserved: may carry anything; c60-a1: a hashed file part is read through the
 * host binary-upload attestation, never its stand-in). A plaintext value may ride on any custody cookie the `Cookie`
 * header no longer shows; an HMAC may ride on any request without custody atoms.
 */
export function requestMayCarry(
  e: Entry,
  sent: CarrierBody,
  plane: CookiePlane,
  v: string,
): boolean {
  const view = cookieViewOf(e),
    atoms = e.wireAuthCustody?.wireCredentialAtoms
  if (plane === 'plain')
    return (
      carrierBodyMayCarry(sent, e.binaryUploadCanariesCarried, v) ||
      (!!cookieAtoms(e)?.length && view?.kind !== 'plain')
    )
  return sent.kind === 'unobserved' || !atoms || atoms.some(a => a.valueHmac === v)
}

/** `e`'s response may have issued the cookie value `v` (plaintext `Set-Cookie`, or a custody `minted` transition). */
export function responseMayMint(e: Entry, plane: CookiePlane, v: string): boolean {
  const lines = headerValues(e.step.responseHeaders, 'set-cookie'),
    t = e.wireAuthCustody?.setCookieTransitions
  if (plane === 'atoms') return !t || t.some(x => x.kind === 'minted' && x.valueHmac === v)
  const plain = (setCookiePairs(e.step) ?? []).filter(([, x]) => x && !isRedacted(x)).length
  return lines.some(l => l.includes(v)) || (t?.filter(x => x.kind === 'minted').length ?? 0) > plain
}

/** Every non-empty cookie `e`'s response issues on `plane`; null on a folded, empty or deleting `Set-Cookie`. */
export function issuedCookies(e: Entry, plane: CookiePlane): Array<[string, string]> | null {
  const plain = setCookiePairs(e.step)
  if (plane === 'plain' || !plain) return plain && plain.every(([, v]) => !!v) ? plain : null
  const t = e.wireAuthCustody?.setCookieTransitions ?? []
  const minted = t.flatMap((x): Array<[string, string]> =>
    x.kind === 'minted' ? [[x.name, x.valueHmac]] : [],
  )
  // Custody records every raw `Set-Cookie`: a cleared one, or a recorded line it never saw, fails closed.
  const names = new Set(minted.map(([n]) => n))
  return minted.length === t.length && plain.every(([n]) => names.has(n)) ? minted : null
}

/** Every cookie a response mints, on each plane it reads (the walk's rule 2/7 mint sources). */
export const mintsOf = (e: Entry): Array<readonly [CookiePlane, string, string]> => [
  ...(setCookiePairs(e.step) ?? []).map(([n, v]) => ['plain', n, v] as const),
  ...(e.wireAuthCustody?.setCookieTransitions ?? []).flatMap(t =>
    t.kind === 'minted' ? [['atoms', t.name, t.valueHmac] as const] : [],
  ),
]

/** ABN R6: a host-bound anti-forgery header of an exchange and the one jar cookie it copies. */
export interface HostMirror {
  readonly header: string
  readonly cookie: string
}
const namesHeader = (names: readonly string[] | undefined, header: string): boolean =>
  !!names?.some(h => lowerName(h) === header)
/**
 * ABN R6 (wordlist-free): the anti-forgery header of `e` copies exactly one non-vault, script-readable jar cookie `N`,
 * read from the sealed broker binding (`csrfWireBinding`, stamped before redaction), never from names: the binder
 * injected the header itself and stamped `N`; the header is no `Cookie` / RFC 9110 credentials field, no vault or
 * caller credential header and no custody credential atom. ABN R7: when the recorded headers carry it, it is sent
 * once, non-empty; when they do not (the live seam records only the caller's headers), the broker's wire names list it
 * (a persona hop), or, on a hop without wire provenance (an anonymous jar), the cookie plane is broker custody. Every
 * cookie name `e` sends is sent once on the one plane that reads (`cookieViewOf`; ABN R7: all names, not only `N`), `N`
 * among them; both values are equal when both are recorded unredacted; `N` is no vault cookie on the wire; and an
 * `earlier` same-origin response issued `N`, never `HttpOnly` (a folded line naming `N` fails closed).
 */
export function hostMirrorHeader(e: Entry, earlier: readonly Entry[]): HostMirror | null {
  const b = e.csrfWireBinding,
    n = b?.mirroredCookie,
    header = lowerName(b?.headerName ?? ''),
    wire = e.wireCredentialProvenance
  if (!n || !header || header === 'cookie' || isRfcCredentialsField(header)) return null
  if (
    namesHeader(wire?.vaultHeaderNames, header) ||
    namesHeader(wire?.callerAuthHeaderNames, header)
  )
    return null
  const atoms = e.wireAuthCustody?.wireCredentialAtoms ?? []
  if (atoms.some(a => a.carrier !== 'cookie' && lowerName(a.name) === header)) return null
  const view = cookieViewOf(e),
    sent = headerValues(e.step.requestHeaders, header),
    hv = sent[0]?.trim() ?? ''
  if (!view) return null
  const onWire =
    sent.length === 0
      ? wire
        ? namesHeader(wire.headerNames, header)
        : view.kind === 'atoms'
      : sent.length === 1 && !!hv
  if (!onWire) return null
  const names = view.pairs.map(([k]) => k)
  const cv = view.pairs.find(([k]) => k === n)?.[1]
  if (new Set(names).size !== names.length || cv === undefined) return null
  if (view.kind === 'plain' && hv && !isRedacted(cv) && !isRedacted(hv) && cv !== hv) return null
  if (wire?.vaultCookieNames.includes(n)) return null
  const o = originKeyOf(e)
  const lines = earlier
    .filter(x => originKeyOf(x) === o)
    .flatMap(x => headerValues(x.step.responseHeaders, 'set-cookie').flatMap(v => v.split('\n')))
  const issued = lines.filter(l => splitPair(l.split(';', 1)[0]!)?.[0] === n)
  // @syntactic-regex: RFC 6265 folded Set-Cookie comma outside an IMF-fixdate
  const folded = lines.some(l => l.includes(n) && l.replace(IMF_EXPIRES_RE, '').includes(','))
  return issued.length > 0 && !folded && !issued.some(isHttpOnlyLine) ? { header, cookie: n } : null
}
