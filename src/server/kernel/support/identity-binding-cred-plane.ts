/**
 * C-16 / N-B1-1: the credential custody plane `identity_binding` and `auth_state_machine` share. A live broker keeps the
 * persona-vault credential and the session jar off `FactExchange.requestHeaders`, so a header scan reads every live round
 * as credential-free. The exchange's sealed run-scoped HMAC atoms (`wireAuthCustody`) are its credential instead; the
 * header scan stays only for exchanges the broker never projected.
 *
 * An HMAC compares whole values only: it never finds a credential inside a body. Every question the sealed plane cannot
 * answer (custody missing on one side, a masked caller credential, an unreadable mint beside a token-sized request value)
 * reads as unobserved and fails closed.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import { setCookieAttributes, setCookieLines } from '../../core/http/html-wire-codec.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import { hasReflectionInRequest } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import { extractWireLeafSet, wireHeaderValues } from '../wire-leaves.ts'
import { decodeUrlencodedPlane } from './decoded-request-plane.ts'
import {
  isMaskedWireValue,
  isVolatileTransportHeader,
  principalCredParity,
} from './request-credentials.ts'

const MIN_ATOM_LEN = 8
/** Shortest credential value one raw-text match may bind. */
export const STRONG_ATOM_LEN = 12
/** Raw request headers that carry a principal credential when the broker projected no custody. */
export const CRED_HDRS: readonly string[] = ['authorization', 'cookie', 'x-api-key', 'x-auth-token']

/** The credential one request carried, on the one plane that can read it. */
export type CredentialPlane =
  | {
      readonly kind: 'sealed_atoms'
      /** Every credential value the request put on the wire. */
      readonly atomHmacs: readonly WireBindingHmac[]
      /** The persona vault put one of the atoms on the wire. */
      readonly personaBound: boolean
      /** Caller-sent credential text still readable on the fact (never the vault's or the jar's). */
      readonly callerAtoms: readonly string[]
    }
  | { readonly kind: 'header_plane'; readonly atoms: readonly string[] }
  | { readonly kind: 'unobserved' }

/** Whether an exchange shows a credential: `unobserved` never proves it absent. */
export type CredentialSighting = 'seen' | 'absent' | 'unobserved'

/** Every recorded value of one header (never a folded last-wins one). */
const headerValues = (headers: Readonly<Record<string, string>>, name: string): readonly string[] =>
  wireHeaderValues(headers).values.get(name) ?? []

/** Raw-header credentials: bearer / api-key tokens and cookie values (>= 8 chars). */
function headerAtoms(ex: FactExchange): string[] {
  const out: string[] = []
  for (const h of CRED_HDRS) {
    const parts = headerValues(ex.requestHeaders, h).flatMap(v =>
      h === 'cookie'
        ? v.split(';').map(p => p.slice(p.indexOf('=') + 1))
        : [v.trim().split(/\s+/).pop() ?? ''],
    )
    for (const p of parts) if (p.trim().length >= MIN_ATOM_LEN) out.push(p.trim())
  }
  return out
}

/** Credential text readable on the fact: a masked placeholder on a sealed exchange names no value. */
export const readableCredAtoms = (ex: FactExchange): string[] =>
  ex.wireAuthCustody === null ? headerAtoms(ex) : headerAtoms(ex).filter(a => !isMaskedWireValue(a))

export function credentialPlaneOf(ex: FactExchange): CredentialPlane {
  const c = ex.wireAuthCustody
  if (c === null) return { kind: 'header_plane', atoms: headerAtoms(ex) }
  if (c.livenessAblatedAtomHmac !== null || c.wireCredentialAtoms.length === 0)
    return { kind: 'unobserved' }
  // Two values in one slot: servers pick first-wins or last-wins, so neither is the credential.
  const slots = new Set(c.wireCredentialAtoms.map(a => JSON.stringify([a.carrier, a.name])))
  if (slots.size !== c.wireCredentialAtoms.length) return { kind: 'unobserved' }
  const bound = new Set<string>(
    c.hostPersonaBinding.kind === 'persona' ? c.hostPersonaBinding.atomHmacs : [],
  )
  // A masked caller credential the vault does not own has no readable origin (it may be handed over in a body).
  const maskedCaller = CRED_HDRS.some(
    h =>
      headerValues(ex.requestHeaders, h).some(isMaskedWireValue) &&
      c.wireCredentialAtoms.some(
        a =>
          (h === 'cookie' ? a.carrier === 'cookie' : a.carrier === 'header' && a.name === h) &&
          !bound.has(a.valueHmac),
      ),
  )
  if (maskedCaller) return { kind: 'unobserved' }
  return {
    kind: 'sealed_atoms',
    atomHmacs: c.wireCredentialAtoms.map(a => a.valueHmac),
    personaBound: bound.size > 0,
    callerAtoms: readableCredAtoms(ex),
  }
}

const mintedHmacs = (ex: FactExchange): readonly WireBindingHmac[] =>
  (ex.wireAuthCustody?.setCookieTransitions ?? []).flatMap(t =>
    t.kind === 'minted' ? [t.valueHmac] : [],
  )
const sentHmacs = (ex: FactExchange): readonly WireBindingHmac[] =>
  (ex.wireAuthCustody?.wireCredentialAtoms ?? []).map(a => a.valueHmac)
const meets = (xs: readonly string[], ys: readonly string[]): boolean =>
  xs.some(x => ys.includes(x))

/**
 * R's plane holds a credential worth binding: readable text of token length, a persona-vault atom, or a jar atom some
 * `own` (same-actor) exchange was minted. A lone jar cookie of unknown origin is no principal credential. A `rotated` sealed
 * credential is left to `sealedRotationAttested`, which holds every fresh atom to F's own mint.
 */
export function holdsStrongCredential(
  plane: CredentialPlane,
  own: readonly FactExchange[],
  rotated: boolean,
): boolean {
  switch (plane.kind) {
    case 'header_plane':
      return plane.atoms.some(a => a.length >= STRONG_ATOM_LEN)
    case 'sealed_atoms':
      return (
        rotated ||
        plane.personaBound ||
        plane.callerAtoms.some(a => a.length >= STRONG_ATOM_LEN) ||
        own.some(x => meets(mintedHmacs(x), plane.atomHmacs))
      )
    case 'unobserved':
      return false
    default:
      return assertNever(plane)
  }
}

/** Whether `ex` (its full `text`) sent or was issued a credential of `plane`. */
export function credentialSeenOn(
  plane: CredentialPlane,
  ex: FactExchange,
  text: string,
): CredentialSighting {
  switch (plane.kind) {
    case 'header_plane':
      if (plane.atoms.some(a => text.includes(a))) return 'seen'
      // A credential only broker custody saw is on another plane than C's text.
      return sentHmacs(ex).length + mintedHmacs(ex).length > 0 ? 'unobserved' : 'absent'
    case 'sealed_atoms':
      if (plane.callerAtoms.some(a => text.includes(a))) return 'seen'
      if (ex.wireAuthCustody === null) return 'unobserved'
      return meets([...sentHmacs(ex), ...mintedHmacs(ex)], plane.atomHmacs) ? 'seen' : 'absent'
    case 'unobserved':
      return 'unobserved'
    default:
      return assertNever(plane)
  }
}

/** Whether `ex`'s response may have issued a credential of `plane` (missing custody may have: fail closed). */
export function mayIssueCredential(
  plane: CredentialPlane,
  ex: FactExchange,
  responseText: string,
): boolean {
  const sent = JSON.stringify(ex.requestHeaders)
  const inText = (atoms: readonly string[]): boolean =>
    atoms.some(a => responseText.includes(a) && !sent.includes(a))
  switch (plane.kind) {
    case 'header_plane':
      return inText(plane.atoms)
    case 'sealed_atoms':
      return (
        ex.wireAuthCustody === null ||
        meets(mintedHmacs(ex), plane.atomHmacs) ||
        inText(plane.callerAtoms)
      )
    case 'unobserved':
      return true
    default:
      return assertNever(plane)
  }
}

const headerCredKey = (ex: FactExchange): string =>
  JSON.stringify(CRED_HDRS.map(h => headerValues(ex.requestHeaders, h).filter(v => v !== '')))

/** Two exchanges' credentials: raw header equality with no custody on either side, else sealed principal parity. */
export function credentialRelation(
  a: FactExchange,
  b: FactExchange,
): 'same' | 'distinct' | 'unknown' {
  if (a.wireAuthCustody === null && b.wireAuthCustody === null)
    return headerCredKey(a) === headerCredKey(b) ? 'same' : 'distinct'
  const parity = principalCredParity(a, b)
  return parity === 'none' ? 'unknown' : parity
}

/** The recorded value of the cookie `name` that `ex` minted; `null` when the record masks, cuts or lacks it. */
function recordedMint(ex: FactExchange, name: string): string | null {
  const minted = headerValues(ex.responseHeaders, 'set-cookie')
    .flatMap(setCookieLines)
    .flatMap(line => {
      const cookie = setCookieAttributes(line)
      return cookie?.name === name ? [cookie.value] : []
    })
  const value = minted.length === 1 ? minted[0]! : ''
  return value === '' || isMaskedWireValue(value) ? null : value
}

/** `ex`'s request submits a value that could be a session token (token-sized, masked, or in a body no decoder reads;
 * `body`: its sealed request text, `null` = unobserved). */
function submitsOpaqueValue(ex: FactExchange, body: string | null): boolean {
  const tokenSized = (v: string): boolean =>
    v.trim().length >= STRONG_ATOM_LEN || isMaskedWireValue(v)
  if (body === null) return true
  const sent = extractWireLeafSet({ body, headers: ex.requestHeaders })
  if (sent.truncated || sent.kind === 'opaque') return true
  if (sent.leaves.some(l => l.format !== 'hdr' && l.format !== 'cookie' && tokenSized(l.value)))
    return true
  const [path = '', ...query] = (ex.pathAndQuery.split('#', 1)[0] ?? '').split('?')
  const params = decodeUrlencodedPlane(query.join('?'), 'literal')
  if (params.kind !== 'pairs' || params.pairs.some(([, v]) => tokenSized(v))) return true
  const template = ex.pathTemplate.split('/')
  if (path.split('/').some((s, i) => s !== template[i] && tokenSized(s))) return true
  return Object.entries(ex.requestHeaders).some(
    ([h, v]) =>
      !CRED_HDRS.includes(h) &&
      !isNonCredentialShapingHeader(h) &&
      !isVolatileTransportHeader(h) &&
      tokenSized(v),
  )
}

/**
 * Sealed-plane rotation: every credential R carries that F did not is a cookie F's own response minted under that name,
 * and no exchange that may precede F sent it or was issued it. F must not merely echo a caller-supplied session: a
 * readable mint is searched for in every such exchange, and an unreadable one is refused when F submits any value that
 * could be it. A token F returned only in its body has no custody record, so it never attests.
 */
export function sealedRotationAttested(
  exchanges: readonly FactExchange[],
  f: FactExchange,
  r: FactExchange,
  before: (a: FactExchange, b: FactExchange) => boolean,
  text: {
    readonly request: (ex: FactExchange) => string | null
    readonly response: (ex: FactExchange) => string
  },
): boolean {
  const minting = f.wireAuthCustody,
    carried = r.wireAuthCustody
  if (minting === null || carried === null || credentialPlaneOf(f).kind !== 'sealed_atoms')
    return false
  const held = sentHmacs(f),
    fresh = carried.wireCredentialAtoms.filter(a => !held.includes(a.valueHmac)),
    prior = exchanges.filter(x => x === f || !before(f, x))
  if (fresh.length === 0 || prior.some(x => x.wireAuthCustody === null)) return false
  return fresh.every(a => {
    const mints = minting.setCookieTransitions.filter(t => t.name === a.name)
    const mint = mints[0]
    if (a.carrier !== 'cookie' || mints.length !== 1 || mint?.kind !== 'minted') return false
    if (mint.valueHmac !== a.valueHmac) return false
    if (
      prior.some(
        x =>
          sentHmacs(x).includes(a.valueHmac) || (x !== f && mintedHmacs(x).includes(a.valueHmac)),
      )
    )
      return false
    const value = recordedMint(f, a.name)
    if (value === null) return !submitsOpaqueValue(f, text.request(f))
    return (
      value.length >= STRONG_ATOM_LEN &&
      !prior.some(
        x =>
          hasReflectionInRequest(x, value) ||
          JSON.stringify(x.requestHeaders).includes(value) ||
          (x !== f && text.response(x).includes(value)),
      )
    )
  })
}

/**
 * Whether `ex` may have minted a credential one of the `own` (same-actor) exchanges carries on the sealed plane: it set
 * that cookie, it has no custody, or it was sent without any of the `used` credentials (a sign-in whose token came back
 * in a body the sealed plane cannot match). Always `false` when no `own` exchange is sealed.
 */
export function mayMintSealedCredential(
  ex: FactExchange,
  own: readonly FactExchange[],
  used: FactExchange,
): boolean {
  const held = own.flatMap(sentHmacs)
  if (held.length === 0) return false
  if (ex.wireAuthCustody === null) return true
  const sent = sentHmacs(ex)
  return (
    mintedHmacs(ex).some(h => held.includes(h) && !sent.includes(h)) ||
    !meets(sent, sentHmacs(used))
  )
}
