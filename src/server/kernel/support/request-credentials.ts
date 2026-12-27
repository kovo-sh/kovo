/**
 * C32-W1-K2 / C49 request-credential helpers for the fact graph and the dynamic RBAC / tenancy premises (pure kernel
 * support).
 *
 * Credential identity lives in request headers only: the canonical forwarding vocabulary of
 * `core/http/credential-headers.ts` plus the custody header names the broker / vault attested for that exchange
 * (`FactExchange.attestedAuthHeaders`). Everything else a request carries is request identity. Attested names are
 * filtered fail-closed against the core `NON_CREDENTIAL_SHAPING_HEADERS` deny-set: a framing, routing, tenant- or role-selector
 * header can never be laundered into a credential, so it always stays a request-shaping difference.
 *
 * C108-W0: also the principal credential identity (`credIdentity` / `credKey` / `credPair` / `principalCredParity`) shared by the
 * legacy RBAC oracles, the C95 replacements and the host (`verify/replay/kernel-input-snapshot.ts`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  isNonCredentialShapingHeader,
  isPrincipalCredentialHeader,
} from '../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import type {
  WireBindingHmac,
  WireCredentialProvenance,
} from '../../core/ports/kernel-host-ports.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isHostCsrfScrubDigest } from './host-csrf-placeholder.ts'
import { hostInstantOf, strictlyBeforeByHostOrder, type HostOrderArm } from './host-order.ts'
import { foldRequestHeaders } from './object-address-planes.ts'

/** Fixed low-entropy anon header-presence-only guard differential sentinel (local to preserve kernel -> boundary DAG). */
export const KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL = 'kovo-invalid-probe'
const SYNTHETIC_INVALID_PROBE_BEARER_RE = /^[ \t]*Bearer[ \t]+kovo-invalid-probe[ \t]*$/i

/** True ONLY when `headerName` is exact `Authorization` and `headerValue` is exact `Bearer kovo-invalid-probe`. */
export const isSyntheticProbeSentinelHeader = (headerName: string, headerValue: unknown): boolean =>
  headerName.trim().toLowerCase() === 'authorization' &&
  typeof headerValue === 'string' &&
  SYNTHETIC_INVALID_PROBE_BEARER_RE.test(headerValue)

/** RFC 9110 `token` grammar over lowercase names; anything else is not a header name and never attests. */
const HEADER_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9a-z-]+$/

/**
 * R3-05 (C49): pre-C49 kernel custody names outside the forwarding set. They stay credentials when unattested, so a
 * producer that does not thread attestation never reads them as anonymous or request-shaping (attestation only adds).
 */
const KERNEL_CRED_FLOOR: ReadonlySet<string> = new Set(['api-key', 'private-token', 'x-token'])

/** Host-added volatile transport / trace header (lowercase wire name): the one `core/http/header-read.ts` binding. */
export { isVolatileTransportHeader }

/** Header names that can never carry a principal credential: request-shaping or volatile transport (lowercase wire name). */
const isKnownNonCredentialHeader = (lower: string): boolean =>
  isNonCredentialShapingHeader(lower) || isVolatileTransportHeader(lower)

/**
 * Canonical broker-attested auth header names: trimmed, lowercased, RFC 9110 tokens only, deduplicated and sorted.
 * Shaping and volatile transport headers are dropped fail-closed (they stay request-identity differences).
 */
export function canonicalAttestedAuthHeaders(
  raw: readonly unknown[] | null | undefined,
): readonly string[] {
  const out = new Set<string>()
  for (const name of raw ?? []) {
    if (typeof name !== 'string') continue
    const lower = name.trim().toLowerCase()
    if (!HEADER_TOKEN_RE.test(lower) || isKnownNonCredentialHeader(lower)) continue
    out.add(lower)
  }
  return Object.freeze([...out].sort())
}

/**
 * Principal-credential predicate for one exchange: the canonical forwarding vocabulary, the kernel floor, plus that
 * exchange's own attested custody names. Shaping headers are rejected again here so a hand-built fact cannot smuggle one in.
 */
export function exchangeAuthHeaderPredicate(
  ex: Pick<FactExchange, 'attestedAuthHeaders'>,
): (name: string) => boolean {
  const attested = new Set(canonicalAttestedAuthHeaders(ex.attestedAuthHeaders))
  return name => {
    const lower = name.trim().toLowerCase()
    return (
      lower.length > 0 &&
      !isNonCredentialShapingHeader(lower) &&
      (KERNEL_CRED_FLOOR.has(lower) || isPrincipalCredentialHeader(lower, attested))
    )
  }
}

/** Host custody names standing in for `attestedAuthHeaders` on an exchange outside the fact graph. */
type CustodyNames = Pick<WireCredentialProvenance, 'callerAuthHeaderNames' | 'vaultHeaderNames'>

/**
 * Guard-audit R13: the one principal-credential predicate for an exchange carrying host wire custody instead of
 * `attestedAuthHeaders` (the proof-kernel control stages): the broker's caller-auth and the vault's header names are
 * its attestation, under the same shaping deny-set and kernel floor as {@link exchangeAuthHeaderPredicate}.
 */
export const custodyAuthHeaderPredicate = (
  wire: CustodyNames | null | undefined,
): ((name: string) => boolean) =>
  exchangeAuthHeaderPredicate({
    attestedAuthHeaders: [
      ...(wire?.callerAuthHeaderNames ?? []),
      ...(wire?.vaultHeaderNames ?? []),
    ],
  })

/** The request-header plane of an exchange: all that credential and header-parity checks read. */
export type HeaderPlane = Pick<FactExchange, 'requestHeaders' | 'attestedAuthHeaders'>

/** Sorted `[name, trimmedValue]` pairs of the exchange's non-empty principal-credential request headers. */
export function credentialHeaderEntries(ex: HeaderPlane): Array<[string, string]> {
  const isAuth = exchangeAuthHeaderPredicate(ex)
  return Object.entries(ex.requestHeaders)
    .filter(([h, v]) => isAuth(h) && v.trim())
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

/**
 * c60-cce2f35305: the exchange carried no credential on either plane: none on the recorded headers and none the broker
 * attested. The live recorder scrubs a vault credential off the headers, so sealed custody may be its only record.
 */
export const hasNoCredential = (ex: HeaderPlane & Pick<FactExchange, 'wireAuthCustody'>): boolean =>
  credentialHeaderEntries(ex).length === 0 &&
  (ex.wireAuthCustody?.wireCredentialAtoms.length ?? 0) === 0

/** One credential value a request carried: its canonical (carrier, name, rawValue) key and comparable bare values. */
export interface CredentialValueAtom {
  readonly key: string
  readonly values: readonly string[]
  /** A whole `=`-less, `;`-less cookie plane (e.g. a KIS `kis-fp:` digest): compared whole, never split into pairs. */
  readonly opaque: boolean
}

/** RFC 6265 §4.1.1 optional DQUOTE wrapper around a cookie value (`null` when unquoted). */
const unquotedCookieValue = (v: string): string | null =>
  v.length >= 2 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1) : null

/** RFC 9110 §11.1 `<scheme> <credentials>` credentials segment after the first ASCII space or tab (`null` when absent). */
function authSchemePayload(v: string): string | null {
  const sp = v.indexOf(' '),
    tab = v.indexOf('\t')
  const at = sp < 0 ? tab : tab < 0 ? sp : Math.min(sp, tab)
  if (at <= 0) return null
  const rest = v.slice(at + 1).trim()
  return rest.length > 0 ? rest : null
}

/**
 * c60-3c0b727695: credential atoms of recorded credential header entries, split as the broker splits
 * `wireCredentialAtoms` (one atom per `Cookie` pair, one per other credential header), so a benign jar cookie riding
 * beside the session is its own atom, never a different serialized credential. Every ambiguous or unreadable plane
 * fails closed (`null`): redacted/masked placeholders, malformed or empty-name cookie pairs, whitespace inside a cookie
 * name, repeated cookie names, or a cookie plane with no non-empty value. Equivalent syntactic encodings (RFC 6265
 * DQUOTE-wrapped cookies, RFC 9110 case-insensitive auth schemes / extra scheme whitespace, cross-carrier Bearer vs
 * cookie) keep distinct `key`s (never falsely bind as `same`) while sharing a comparable bare value (never falsely
 * contradict as `principal_mismatch`).
 */
export function credentialValueAtoms(
  entries: readonly (readonly [string, string])[],
): readonly CredentialValueAtom[] | null {
  const atoms: CredentialValueAtom[] = [],
    headerNames = new Set<string>(),
    cookieNames = new Set<string>()
  const push = (carrier: string, name: string, rawVal: string, values: readonly string[]): void => {
    atoms.push({ key: JSON.stringify([carrier, name, rawVal]), values, opaque: false })
  }
  for (const [rawName, rawValue] of entries) {
    if (isMaskedCredential(rawValue) || rawValue.includes('\r') || rawValue.includes('\n'))
      return null
    const name = rawName.trim().toLowerCase()
    if (name === '' || headerNames.has(name)) return null
    headerNames.add(name)
    if (name !== 'cookie') {
      const val = rawValue.trim()
      if (val === '') continue
      const payload = authSchemePayload(val)
      push('header', name, val, payload !== null ? [val, payload] : [val])
      continue
    }
    const whole = rawValue.trim()
    if (whole !== '' && !whole.includes('=') && !whole.includes(';')) {
      atoms.push({ key: JSON.stringify(['cookie', null, whole]), values: [whole], opaque: true })
      continue
    }
    for (const pair of rawValue.split(';').map(p => p.trim())) {
      if (pair === '') continue
      const eq = pair.indexOf('=')
      if (eq <= 0) return null
      const rawCookie = pair.slice(0, eq),
        cookie = rawCookie.trim()
      if (
        cookie === '' ||
        rawCookie !== cookie ||
        cookie.includes(' ') ||
        cookie.includes('\t') ||
        cookieNames.has(cookie)
      )
        return null
      cookieNames.add(cookie)
      const rawVal = pair.slice(eq + 1),
        val = rawVal.trim()
      const unq = unquotedCookieValue(val)
      const values =
        unq !== null
          ? unq.trim() === ''
            ? []
            : [...new Set([rawVal, val, unq])]
          : val === ''
            ? []
            : rawVal === val
              ? [val]
              : [rawVal, val]
      push('cookie', cookie, rawVal, values)
    }
  }
  return atoms.some(a => a.values.length > 0) ? atoms : null
}

/**
 * recall-cf7fe12448: who a read's request plane shows. `credential_free`: no credential on any plane. `guest_bound`:
 * nobody signed in, and every wire credential is a cookie the host stamped as a signed-out visitor's own jar.
 * `credentialed`: everything else, every ambiguous plane included.
 */
export type UnauthenticatedReadCustody = 'credential_free' | 'guest_bound' | 'credentialed'

/**
 * The {@link UnauthenticatedReadCustody} of one exchange, for a caller that already holds a served read: a guest jar
 * never credits a write or a refusal, and strict anonymity stays {@link hasNoCredential}. `ledgerHasProjectedCustody`:
 * some exchange of the same ledger carries broker custody, so one without it is unattested, never credential-free.
 */
export function unauthenticatedReadCustody(
  fact: FactExchange,
  ledgerHasProjectedCustody: boolean,
): UnauthenticatedReadCustody {
  const custody = fact.wireAuthCustody
  const isAuth = exchangeAuthHeaderPredicate(fact)
  const attested = (fact.attestedAuthHeaders ?? []).filter(isAuth)
  const unbound =
    custody !== null &&
    custody.hostPersonaBinding.kind === 'unbound' &&
    custody.livenessAblatedAtomHmac === null
  if (fact.isAnonymous && hasNoCredential(fact) && attested.length === 0)
    return (custody === null ? !ledgerHasProjectedCustody : unbound)
      ? 'credential_free'
      : 'credentialed'
  if (fact.canonicalActor !== null || !unbound || custody.wireCredentialAtoms.length === 0)
    return 'credentialed'
  const authNames = [...Object.keys(fact.requestHeaders).filter(isAuth), ...attested]
  if (!authNames.every(h => h.trim().toLowerCase() === 'cookie')) return 'credentialed'
  const guest = new Set<string>(custody.guestAtomHmacs ?? [])
  if (!custody.wireCredentialAtoms.every(a => a.carrier === 'cookie' && guest.has(a.valueHmac)))
    return 'credentialed'
  // A recorded cookie the broker projected no atom for is a credential nobody stamped.
  const entries = credentialHeaderEntries(fact)
  if (entries.length === 0) return 'guest_bound'
  if (credentialValueAtoms(entries)?.every(a => !a.opaque) !== true) return 'credentialed'
  const stamped = new Set(custody.wireCredentialAtoms.map(a => a.name))
  // Readable, so every non-empty pair spells one unrepeated `name=value`.
  const pairs = entries.flatMap(([, v]) => v.split(';').map(pair => pair.trim())).filter(Boolean)
  return pairs.every(pair => stamped.has(pair.slice(0, pair.indexOf('='))))
    ? 'guest_bound'
    : 'credentialed'
}

/** Principal contrast of two credential atom sets. */
export type CredentialAtomContrast = 'same' | 'disjoint' | 'shared_value' | 'unobserved'

/**
 * pmr-59b34e222d6f p0-2 / c60-3c0b727695: the one principal contrast over credential atoms. Equal key sets are the same
 * principal; only wires sharing no credential value (under any carrier or name) are distinct. Any shared value without
 * equal key sets (an extra jar cookie, a rotated CSRF cookie, one credential re-carried elsewhere) proves neither.
 */
export function credentialAtomContrast(
  a: readonly CredentialValueAtom[] | null,
  b: readonly CredentialValueAtom[] | null,
): CredentialAtomContrast {
  if (a === null || b === null || a.length === 0 || b.length === 0) return 'unobserved'
  // An opaque cookie plane contrasts only another opaque plane: against split pairs it proves neither principal.
  if (a.some(x => x.opaque) !== b.some(x => x.opaque)) return 'unobserved'
  const [ka, kb] = [new Set(a.map(x => x.key)), new Set(b.map(x => x.key))]
  if (ka.size === kb.size && [...ka].every(k => kb.has(k))) return 'same'
  const vb = new Set(b.flatMap(x => x.values))
  return a.some(x => x.values.some(v => vb.has(v))) ? 'shared_value' : 'disjoint'
}

/**
 * QA 6bade8aad: the raw request header record repeats a name once trimmed and lowercased (`Prefer` + `prefer`,
 * ` Accept` + `accept`). A folded plane keeps one copy while a first-wins server may read the other, so no witness,
 * probe or credential binding may read it. Reads the raw record: a fact deduped from a clean same-id copy hides it.
 */
export const repeatsHeaderName = (raw: {
  readonly requestHeaders?: Readonly<Record<string, string>> | null
}): boolean => foldRequestHeaders(raw.requestHeaders).kind === 'duplicate_key'

/**
 * Request-header parity modulo credentials and volatile transport headers. Each side drops only its own credential
 * headers, so a header one side attests but the other merely carries (or any one-sided shaping header such as a mode
 * or role selector) is a mismatch. c60-80c664c601 G8: a masked / redacted value hides the wire value, so it never
 * compares equal, not even to the same placeholder.
 */
export function nonCredHeadersMatch(a: HeaderPlane, b: HeaderPlane): boolean {
  // c60-fce987ea7f G10: a case-variant repeat (`X-Org` + `x-org`) is two readings, never folded last-wins: it binds
  // only a raw-identical repeat on the other side.
  if (repeatsHeaderName(a) || repeatsHeaderName(b)) return rawNonCredPlane(a) === rawNonCredPlane(b)
  const am = nonCredPlane(a),
    bm = nonCredPlane(b)
  if (am === null || bm === null) return false
  return am.size === bm.size && [...am].every(([k, v]) => bm.get(k) === v)
}

/**
 * The folded non-credential, non-volatile header plane (lowercase name -> trimmed value) apart from `skip`; `null` =
 * unreadable (a masked / redacted value). Callers reject a repeated header name before folding.
 */
function nonCredPlane(
  ex: HeaderPlane,
  skip: (lowerName: string) => boolean = () => false,
): Map<string, string> | null {
  const isAuth = exchangeAuthHeaderPredicate(ex)
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(ex.requestHeaders)) {
    const lk = k.trim().toLowerCase()
    if (!lk || isAuth(lk) || isVolatileTransportHeader(lk) || skip(lk)) continue
    if (isMaskedWireValue(v)) return null
    out.set(lk, v.trim())
  }
  return out
}

/**
 * The raw (unfolded) non-credential, non-volatile header entries apart from `skip`, raw names kept and sorted, as one
 * comparable key.
 */
function rawNonCredPlane(
  ex: HeaderPlane,
  skip: (lowerName: string) => boolean = () => false,
): string {
  const isAuth = exchangeAuthHeaderPredicate(ex)
  const kept = Object.entries(ex.requestHeaders)
    .filter(([k]) => {
      const lk = k.trim().toLowerCase()
      return lk !== '' && !isAuth(lk) && !isVolatileTransportHeader(lk) && !skip(lk)
    })
    .map(([k, v]) => [k, v.trim()] as const)
  return JSON.stringify(kept.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

/**
 * c60-fce987ea7f G1: one side's credential plane as `carrier:name` -> trimmed value (every non-`Cookie` credential
 * header, every `Cookie` pair, a whole `=`-less cookie plane as one opaque entry). `null` = unreadable: a repeated
 * header or cookie name, a malformed or empty-name cookie pair, or a masked / redacted value.
 */
function credentialPlane(ex: HeaderPlane): Map<string, string> | null {
  const out = new Map<string, string>(),
    seen = new Set<string>()
  for (const [name, raw] of credentialHeaderEntries(ex)) {
    const lk = name.trim().toLowerCase(),
      whole = raw.trim()
    if (isMaskedCredential(raw) || seen.has(lk)) return null
    seen.add(lk)
    if (lk !== 'cookie') {
      out.set(`header:${lk}`, whole)
      continue
    }
    if (!whole.includes('=') && !whole.includes(';')) {
      out.set('cookie-plane:', whole)
      continue
    }
    for (const pair of whole.split(';').map(p => p.trim())) {
      if (pair === '') continue
      const eq = pair.indexOf('=')
      const cookie = eq > 0 ? pair.slice(0, eq).trim() : ''
      if (cookie === '' || out.has(`cookie:${cookie}`)) return null
      out.set(`cookie:${cookie}`, pair.slice(eq + 1).trim())
    }
  }
  return out
}

/**
 * How a paired arm's credential plane must repeat its probe's ({@link credentialPlaneMatch}). `identical`: the same
 * credential header and cookie names with the same values (a repeated read, a twin, a readback, a benign write).
 * `control_subset`: a denied control carries every entry the probe carries with its value; it may add only a header
 * its own custody attests (`attestedAuthHeaders`: a token / factor carrier the probe omits), never a cookie or an
 * unattested header. An anonymous control (no credential header) sheds every carrier. `principal_subset`
 * (c60-81a80963da): `control_subset` without the anonymous shed: the probe's own principal denied (a pre-chain control
 * proving that principal lacked the access the chain grants), so a credential-free control never pairs with a
 * credentialed probe (its 401 proves only that the route needs some credential). `carrier_shed` (route-keyed P1): the
 * denied control of a persona-less capability-derived probe: the probe's own credential plane by exact value minus
 * only its host-attested capability carrier headers (the probe's `attestedAuthHeaders`), adding nothing, so a session
 * cookie riding beside the capability stays bound and an anonymous control binds only a carrier-only probe.
 * `other_principal` (route-keyed P1): a cross-principal reader: its credential headers are its own principal, but a
 * selector cookie rides the cookie plane beside the session and no wire reading tells them apart, so a reader carrying
 * cookies re-carries the probe's cookie plane exactly (a `[redacted]` value exactly where the probe's is redacted); a
 * cookie-free side binds, as does a jar sharing none of the probe's visible cookie pairs (another principal's own).
 * `unattested_reader` (rk2): `other_principal` without the disjoint-jar fallback, for a reader its caller could not bind
 * to another host-attested principal: `current_org=org-b` against `current_org=org-a`, the session riding vault custody
 * off the plane, is a selector-only swap no wire reading tells from another principal's jar, so it fails closed.
 */
export type CredentialParity =
  | 'identical'
  | 'control_subset'
  | 'principal_subset'
  | 'carrier_shed'
  | 'other_principal'
  | 'unattested_reader'

/**
 * c60-fce987ea7f G1 / c60-96d53360f6: credential-plane parity of a paired arm and its probe. A non-session selector
 * cookie (`current_org=org-b`) or an org-scoped `Authorization` token rides the credential plane that
 * {@link nonCredHeadersMatch} skips, and no wire reading tells a rotated session cookie from a swapped same-name selector
 * value, so every cookie pair and credential header binds by exact value: one changed value, an added or dropped
 * entry, or a credential-free side against a credentialed one never binds (only a denied control may be anonymous, and
 * a `control_subset` control may add only its own attested headers, also beside a credential-free probe whose
 * credentials ride host custody). A genuinely rotated session needs host-attested rotation custody, which no sealed
 * plane carries yet. Unreadable (masked, repeated or malformed) fails closed.
 */
export function credentialPlaneMatch(
  probe: HeaderPlane,
  control: HeaderPlane,
  mode: CredentialParity,
): boolean {
  const [pe, ce] = [credentialHeaderEntries(probe), credentialHeaderEntries(control)]
  if (pe.length === 0 && ce.length === 0) return true
  if (mode === 'other_principal' || mode === 'unattested_reader')
    return cookiePlanesBind(probe, control, mode)
  if (ce.length === 0 && mode === 'control_subset') return true
  // `principal_subset` / `identical`: a credentialed control whose probe carries none falls through to the plane check.
  const [p, c] = [credentialPlane(probe), credentialPlane(control)]
  if (p === null || c === null) return false
  if (mode === 'carrier_shed') {
    const carriers = new Set(canonicalAttestedAuthHeaders(probe.attestedAuthHeaders))
    const shed = (k: string): boolean => k.startsWith('header:') && carriers.has(k.slice(7))
    return [...c].every(([k, v]) => p.get(k) === v) && [...p.keys()].every(k => c.has(k) || shed(k))
  }
  if (ce.length === 0) return false
  if (![...p].every(([k, v]) => c.get(k) === v)) return false
  if (mode === 'identical') return p.size === c.size
  const attested = new Set(canonicalAttestedAuthHeaders(control.attestedAuthHeaders))
  return [...c.keys()].every(k => p.has(k) || (k.startsWith('header:') && attested.has(k.slice(7))))
}

/**
 * The `Cookie` credential plane as cookie name -> trimmed value, `null` for a masked / redacted value (a whole `=`-less
 * plane is one `''`-named entry). `undefined` = no cookie credential; `null` = unreadable (a repeated, malformed or
 * empty-name cookie pair).
 */
function maskedCookiePlane(ex: HeaderPlane): Map<string, string | null> | null | undefined {
  const raw = credentialHeaderEntries(ex).filter(([n]) => n.trim().toLowerCase() === 'cookie')
  if (raw.length === 0) return undefined
  if (raw.length > 1) return null
  const whole = raw[0]![1].trim(),
    out = new Map<string, string | null>()
  const valueOf = (v: string): string | null => (isMaskedCredential(v) ? null : v)
  if (!whole.includes('=') && !whole.includes(';')) return out.set('', valueOf(whole))
  for (const pair of whole.split(';').map(p => p.trim())) {
    if (pair === '') continue
    const eq = pair.indexOf('=')
    const name = eq > 0 ? pair.slice(0, eq).trim() : ''
    if (name === '' || out.has(name)) return null
    out.set(name, valueOf(pair.slice(eq + 1).trim()))
  }
  return out
}

/**
 * `other_principal` ({@link CredentialParity}): a cookie-free side binds; else the same cookie plane modulo masks (a
 * `[redacted]` value exactly where the probe's is), or for `other_principal` only a wholly other visible cookie plane
 * (no cookie pair shared: another principal's own session; `unattested_reader` rejects it). A reader re-carrying only part of the probe's plane (its session beside a swapped, added or
 * dropped selector cookie, or one selector beside another session: the wire never tells which) fails closed, as does any
 * mask outside an identical plane.
 */
function cookiePlanesBind(
  probe: HeaderPlane,
  control: HeaderPlane,
  mode: 'other_principal' | 'unattested_reader',
): boolean {
  const [p, c] = [maskedCookiePlane(probe), maskedCookiePlane(control)]
  if (p === undefined || c === undefined) return true
  if (p === null || c === null) return false
  if (p.size === c.size && [...p].every(([k, v]) => c.has(k) && c.get(k) === v)) return true
  if (mode === 'unattested_reader' || [...p.values(), ...c.values()].some(v => v === null))
    return false
  return [...p].every(([k, v]) => c.get(k) !== v)
}

/**
 * c60-fce987ea7f G3 / c60-96d53360f6 G3: non-credential header parity of a denied control: apart from `skip` (the
 * caller's anti-forgery carrier and request-initiator context), the control carries exactly the probe's non-credential,
 * non-volatile headers with the same values. It never adds one (an extra selector or mode header may be what refused
 * it) nor swaps one; only an anonymous control (no credential header) may drop one (it sheds every custody carrier).
 * A repeated header name binds only a raw-identical repeat (an anonymous control may drop the whole name); a masked /
 * redacted value fails closed.
 */
export function nonCredHeadersCover(
  probe: HeaderPlane,
  control: HeaderPlane,
  skip: (lowerName: string) => boolean,
): boolean {
  const anonymous = credentialHeaderEntries(control).length === 0
  if (repeatsHeaderName(probe) || repeatsHeaderName(control)) {
    // rk2: an anonymous control may drop a whole header name (every repeat of it), never fold or swap one it carries.
    const carried = new Set(Object.keys(control.requestHeaders).map(k => k.trim().toLowerCase()))
    const dropped = (lk: string): boolean => anonymous && !carried.has(lk)
    return rawNonCredPlane(probe, lk => skip(lk) || dropped(lk)) === rawNonCredPlane(control, skip)
  }
  const [p, c] = [nonCredPlane(probe, skip), nonCredPlane(control, skip)]
  if (p === null || c === null) return false
  if (![...c.keys()].every(k => p.has(k))) return false
  return [...p].every(([lk, v]) => {
    const cv = c.get(lk)
    return cv === undefined ? anonymous : cv === v
  })
}

/** One recorded arm a liveness ablation reads. */
interface LivenessArm {
  readonly id: string
  readonly method?: string | null
  readonly timestampMs?: number
  readonly requestHeaders?: Readonly<Record<string, string>> | null
}

/**
 * Guard-audit R13 liveness ablation (pure): some `window` arm other than `denied` / `probe`, strictly after `denied`
 * (`strictlyBeforeByHostOrder`: window custody order, and strictly earlier host stamps when both carry one), on the
 * same verb and the caller's `surface` (principal, route template, 2xx outcome), carries `denied`'s exact header plane
 * (every non-volatile header's value or absence, credentials included: R3-05 review, an extra sibling header such as a
 * second anti-forgery carrier is its own plane): that plane did not cause the denial. A repeated header name fails
 * closed, volatile transport headers never count, and an empty `denied` / `probe` differing plane never ablates.
 */
export function livenessAblated<E extends LivenessArm>(
  denied: E,
  probe: E,
  window: readonly E[],
  surface: (g: E) => boolean,
): boolean {
  const plane = (e: E): ReadonlyMap<string, string> | null => {
    const f = foldRequestHeaders(e.requestHeaders)
    return f.kind === 'folded' ? new Map([...f.entries].map(([k, v]) => [k, v.trim()])) : null
  }
  const d = plane(denied),
    p = plane(probe),
    at = window.findIndex(e => e.id === denied.id)
  if (!d || !p || at < 0) return false
  const arm = (e: E, i: number): HostOrderArm & { readonly i: number } => ({
    span: hostInstantOf(e.timestampMs),
    i,
  })
  const after = (g: E, i: number): boolean =>
    strictlyBeforeByHostOrder(arm(denied, at), arm(g, i), (a, b) => a.i < b.i)
  const differing = [...new Set([...d.keys(), ...p.keys()])].filter(
    k => !isVolatileTransportHeader(k) && d.get(k) !== p.get(k),
  )
  const verb = (e: E): string => (e.method ?? '').trim().toUpperCase()
  return (
    differing.length > 0 &&
    window.some((g, i) => {
      const s = plane(g)
      return (
        s !== null &&
        g.id !== denied.id &&
        g.id !== probe.id &&
        after(g, i) &&
        verb(g) === verb(denied) &&
        surface(g) &&
        [...new Set([...d.keys(), ...s.keys()])].every(
          k => isVolatileTransportHeader(k) || s.get(k) === d.get(k),
        )
      )
    })
  )
}

const MASKED_CRED_RE = /\[(?:pii:)?redacted|\*{3}/i
const isMaskedCredential = (value: string): boolean => MASKED_CRED_RE.test(value)
/**
 * c60-80c664c601 G8: a masked / redacted placeholder (`[redacted]`, `***`) hides a wire value: it equals nothing. A host
 * broker CSRF scrub digest (`[redacted:csrf:<session>:<name>#sha256-<hex>]`) is no mask: the host mints it from the
 * exact carrier value it holds, so two equal handles name one host-held value and compare by their exact text.
 */
export const isMaskedWireValue = (value: string): boolean =>
  isMaskedCredential(value) && !isHostCsrfScrubDigest(value.trim())
/** C10/C49 principal identity: credential headers only (canonical + attested), cookie pairs unordered. */
export type CredIdentity =
  | { readonly kind: 'none' }
  | { readonly kind: 'masked' }
  | { readonly kind: 'key'; readonly key: string }
export function credIdentity(f: FactExchange): CredIdentity {
  const k = JSON.stringify(
    credentialHeaderEntries(f)
      .map(([h, v]) => [
        h,
        h === 'cookie'
          ? v
              .split(';')
              .map(c => c.trim())
              .filter(Boolean)
              .sort()
              .join(';')
          : v.trim(),
      ])
      .sort(),
  )
  if (k === '[]') return { kind: 'none' }
  return isMaskedCredential(k) ? { kind: 'masked' } : { kind: 'key', key: k }
}
/**
 * Two-header session pair for `field-scope-rls.ts` until the serialized manifest wave lets it reach the attested
 * identity above; masked material is never a credential (`hasCred` false) and is flagged so aliasing fails closed.
 */
export function credPair(f: FactExchange) {
  const auth = f.requestHeaders['authorization'] ?? '',
    cookie = f.requestHeaders['cookie'] ?? '',
    masked = isMaskedCredential(`${auth}\n${cookie}`)
  return { hasCred: Boolean(auth || cookie) && !masked, masked, auth, cookie }
}
/** The credential identity as one key: '' = none or masked. */
export function credKey(f: FactExchange): string {
  const c = credIdentity(f)
  return c.kind === 'key' ? c.key : ''
}
/**
 * Principal identity that reads sealed broker custody first: when the host projected `wireAuthCustody`, the request
 * header plane is scrubbed and the run-scoped HMAC credential atoms are the identity; otherwise the header plane.
 */
export function principalCredIdentity(f: FactExchange): CredIdentity {
  const c = f.wireAuthCustody
  if (c === null) return credIdentity(f)
  if (c.wireCredentialAtoms.length === 0) return { kind: 'none' }
  const key = c.wireCredentialAtoms.map(a => `${a.carrier}\n${a.name}\n${a.valueHmac}`).sort()
  return { kind: 'key', key: JSON.stringify(key) }
}

/**
 * K3 session parity over `principalCredIdentity`: `same` / `distinct` need both sides keyed, `none` is both
 * credential-free; a masked or one-sided credential, or one custody-sealed side against one header-plane side, is
 * `unknown` and proves neither sameness nor distinctness. Sealed custody sides compare by `custodyParity`.
 */
export function principalCredParity(
  a: FactExchange,
  b: FactExchange,
): 'same' | 'distinct' | 'none' | 'unknown' {
  if ((a.wireAuthCustody === null) !== (b.wireAuthCustody === null)) return 'unknown'
  const x = principalCredIdentity(a),
    y = principalCredIdentity(b)
  if (x.kind === 'key' && y.kind === 'key') {
    if (x.key === y.key) return 'same'
    return a.wireAuthCustody !== null && b.wireAuthCustody !== null
      ? custodyParity(a, a.wireAuthCustody, b, b.wireAuthCustody)
      : headerPlaneParity(a, b)
  }
  return x.kind === 'none' && y.kind === 'none' ? 'none' : 'unknown'
}

/**
 * c60-e6fa9a0081: two keyed header-plane sides whose serialized credential planes differ. As `custodyParity` on sealed
 * custody, only planes sharing no credential atom value (`credentialAtomContrast` `disjoint`) are `distinct`: one shared
 * `Authorization` token or session cookie beside a differing jar/CSRF cookie, or an unreadable plane, proves neither.
 */
function headerPlaneParity(a: FactExchange, b: FactExchange): 'distinct' | 'unknown' {
  const contrast = credentialAtomContrast(
    credentialValueAtoms(credentialHeaderEntries(a)),
    credentialValueAtoms(credentialHeaderEntries(b)),
  )
  return contrast === 'disjoint' ? 'distinct' : 'unknown'
}

/** Run-scoped HMACs of the credential atoms the persona vault put on this hop (empty when `unbound`). */
const vaultAtomHmacs = (
  c: NonNullable<FactExchange['wireAuthCustody']>,
): readonly WireBindingHmac[] =>
  c.hostPersonaBinding.kind === 'persona' ? c.hostPersonaBinding.atomHmacs : []

/**
 * R3-05 P0 017735a066ce: two keyed custody sides whose atom sets differ. The run-scoped HMAC is the credential value,
 * so (as `credentialAtomContrast` on the header plane) only sides sharing no value under any carrier or name are
 * `distinct`: an ambient jar cookie beside one shared credential, or one credential re-carried as header vs cookie,
 * never proves two principals. A shared persona-vault value under two actors is one credential behind two aliased
 * labels: `same`, so every distinctness reader (C10, reader isolation, fingerprint fallbacks) fails closed. Any other
 * shared value (same actor jar churn, an ambient value both jars hold) proves neither: `unknown`.
 */
function custodyParity(
  a: FactExchange,
  ca: NonNullable<FactExchange['wireAuthCustody']>,
  b: FactExchange,
  cb: NonNullable<FactExchange['wireAuthCustody']>,
): 'same' | 'distinct' | 'unknown' {
  const hb = new Set(cb.wireCredentialAtoms.map(t => t.valueHmac))
  const shared = new Set(ca.wireCredentialAtoms.map(t => t.valueHmac).filter(h => hb.has(h)))
  if (shared.size === 0) return 'distinct'
  const vault = [...vaultAtomHmacs(ca), ...vaultAtomHmacs(cb)]
  return a.canonicalActor !== b.canonicalActor && vault.some(h => shared.has(h))
    ? 'same'
    : 'unknown'
}
