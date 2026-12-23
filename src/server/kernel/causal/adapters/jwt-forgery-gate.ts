/**
 * P2-2B-2: the `jwt_oauth_bypass` forgery gate (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist).
 * `adaptJwtOauthBypass` (`./auth-lifecycle-causal-adapter.ts`) runs it only on an evaluator-discharged spec, so every
 * evaluator miss keeps its own typed reason. It owns the token custody of the retired `protocol-state-jwt.ts` oracle:
 *  - served-JWS custody: the forged JWS is none the target served in the round (`servedJwsDigests`);
 *  - JOSE witness: a legacy tamper kind is a signed compact JWS (a claim tamper / foreign issuer also carries a
 *    JSON-object claims set); `alg_none` is an unsecured JWS (`alg: none`, empty signature segment) and, when the
 *    genuine baseline carried a JWS in the same carrier, that baseline JWS is signed (an unsigned baseline makes
 *    `alg: none` the app's own scheme, never a forgery);
 *  - the credential-free `anon_denied` control is a wire `401` / `403` (the legacy oracle's `unauth_control_not_denied`
 *    floor): never an auth-sink redirect (a cross-origin non-OAuth or relative sub-resource `login` an optional-auth
 *    public route serves anonymous callers), a hide-existence `404` or a `5xx`;
 *  - the invalid-credential control: the host's garbage token in the same carrier atom on the same request, no persona
 *    behind it, withheld from a private-leaf read, and auth-denied on the wire. A denial that is not `401` / `403` (an
 *    auth-sink redirect) counts only when `unauthControlDenied` proves it parity-bound and leak-free against the
 *    accepted probe: an encoded `Location` leak, a relative sub-resource `login`, or a cross-origin non-OAuth sink
 *    never vouches for the route.
 */
import type { ProtocolStateSealExchange } from '../../evidence-view/types.ts'
import { sha256Hex } from '../../support/oob-custody-trigger.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../../support/request-credentials.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { unauthControlDenied } from '../../support/unauth-denial-parity.ts'
import { asJson, repeatsJsonKey } from '../../support/json-leaves.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import { probeCredentialCustodyOf } from '../credential-custody.ts'
import {
  adapterMiss,
  assertNever,
  sealedArmById,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'
import { deniedOnWire } from './temporal-revocation-adapter.ts'

/** Where the host placed the wire JWT on the probe (multi-carrier; 2B-Pre-2k2: a bare custom credential header). */
export type WireJwtCarrier =
  | { readonly kind: 'authorization_bearer' }
  | { readonly kind: 'cookie' | 'custom_header'; readonly name: string }

/** Host custody of every compact JWS the target served in the round (SHA-256 hex of each serialization). */
export type JwtTokenCustody =
  | { readonly kind: 'served_jws_digests'; readonly digests: readonly string[] }
  | { readonly kind: 'unobserved' }

/** Legacy tamper kinds a signed forged JWS must witness structurally. */
export type LegacyJwtTamperKind = 'unverified_signature' | 'cross_issuer' | 'tampered_claim'

/** Custody of the wire JWT: only a host forgery is a credential the host never issued. */
export type WireJwtForgery =
  | {
      readonly kind: 'host_forged'
      readonly technique: 'alg_confusion' | 'alg_none' | 'signature_stripped' | LegacyJwtTamperKind
      readonly token: string
      readonly custody: JwtTokenCustody
      /** The host's invalid-credential control (sealed exchange id): the same request, a garbage token in the carrier. */
      readonly invalidControl: string
    }
  | { readonly kind: 'model_supplied' }

type HostForgery = Extract<WireJwtForgery, { readonly kind: 'host_forged' }>

/** The exact header line the carrier puts the forged token on (one atom, nothing beside it). */
export function carrierLine(c: WireJwtCarrier, token: string): readonly [string, string] {
  switch (c.kind) {
    case 'authorization_bearer':
      return ['authorization', `Bearer ${token}`]
    case 'cookie':
      return ['cookie', `${c.name}=${token}`]
    case 'custom_header': // a `Cookie` plane is the cookie carrier's alone (its pairs, never one opaque value)
      return [c.name.trim().toLowerCase() === 'cookie' ? '' : c.name.trim().toLowerCase(), token]
    default:
      return assertNever(c)
  }
}

/** The token one credential header value carries in the carrier's own position (`null`: not that carrier's shape). */
function tokenInCarrier(c: WireJwtCarrier, value: string): string | null {
  const v = value.trim()
  switch (c.kind) {
    case 'authorization_bearer':
      return v.startsWith('Bearer ') ? v.slice('Bearer '.length).trim() : null
    case 'cookie': {
      const pairs = v.split(';').map(pair => pair.trim())
      const hits = pairs.filter(pair => pair.startsWith(`${c.name}=`))
      return hits.length === 1 ? hits[0]!.slice(c.name.length + 1) : null
    }
    case 'custom_header':
      return v
    default:
      return assertNever(c)
  }
}

/** One canonical base64url JOSE segment decoded to a JSON object, else `null` (non-canonical, repeated key, not an object). */
function joseObject(seg: string): Record<string, unknown> | null {
  const bytes = Buffer.from(seg, 'base64url')
  const text = bytes.toString('utf8')
  // A repeated member is ambiguous: `JSON.parse` folds it last-wins, a first-wins verifier reads the other copy.
  if (
    seg === '' ||
    bytes.toString('base64url') !== seg ||
    !Buffer.from(text).equals(bytes) ||
    repeatsJsonKey(text)
  )
    return null
  const v = asJson(text) // undecodable JSON reads `undefined`: no JOSE structure (fail closed)
  return typeof v === 'object' && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null
}

/** A compact JWS's JOSE reading: its `alg`, whether it is signed, and whether its claims set is a JSON object. */
interface JoseReading {
  readonly unsecured: boolean
  readonly signed: boolean
  readonly claimsObject: boolean
}

function readJws(token: string): JoseReading | null {
  const segs = token.split('.')
  if (segs.length !== 3) return null
  const [header, claims, sig] = segs as [string, string, string]
  const alg = joseObject(header)?.['alg']
  if (typeof alg !== 'string' || alg.trim() === '') return null
  const unsecured = alg.trim().toLowerCase() === 'none'
  const canonicalSig = Buffer.from(sig, 'base64url').toString('base64url') === sig
  return {
    unsecured,
    signed: !unsecured && sig !== '' && canonicalSig,
    claimsObject: joseObject(claims) !== null,
  }
}

/** The baseline's reading of one credential header in the carrier's position: no token, an ambiguous one, or one token. */
type CarriedToken =
  | { readonly kind: 'absent' }
  | { readonly kind: 'ambiguous' }
  | { readonly kind: 'token'; readonly token: string }

function carriedToken(c: WireJwtCarrier, value: string): CarriedToken {
  if (c.kind !== 'cookie') {
    const token = tokenInCarrier(c, value)
    return token === null ? { kind: 'ambiguous' } : { kind: 'token', token }
  }
  const hits = value.split(';').filter(pair => pair.trim().startsWith(`${c.name}=`)).length
  if (hits === 0) return { kind: 'absent' }
  const token = tokenInCarrier(c, value)
  return token === null ? { kind: 'ambiguous' } : { kind: 'token', token }
}

/** A sealed broker wire-auth atom in the carrier's own position (header name lowercased, cookie name verbatim). */
function atomInCarrier(c: WireJwtCarrier, carrier: string, name: string): boolean {
  switch (c.kind) {
    case 'authorization_bearer':
      return carrier === 'header' && name.trim().toLowerCase() === 'authorization'
    case 'cookie':
      return carrier === 'cookie' && name === c.name
    case 'custom_header':
      return carrier === 'header' && name.trim().toLowerCase() === carrierLine(c, '')[0]
    default:
      return assertNever(c)
  }
}

/**
 * `alg_none` forges only against a genuine baseline whose own credential in the carrier is a signed JWS (legacy
 * `witnessesKind`: `!b || isSigned(b)`), so the baseline's carrier plane must be fully witnessed (fail closed):
 *  - every baseline credential header in the carrier's position reads one compact JWS, and every such JWS is signed
 *    (an unsigned one makes `alg: none` the app's own scheme; a redacted, opaque or ambiguous one witnesses nothing);
 *  - a baseline that carried no credential there (a host-issued session) confirms only when the sealed broker
 *    wire-auth custody attests it: unattested custody, or a custody atom in the carrier whose header the sealed plane
 *    no longer shows (scrubbed), may hide an unsigned genuine token.
 */
function baselineSignedGap(c: WireJwtCarrier, baseline: CustodyArm): string | null {
  const want = carrierLine(c, '')[0]
  const carried = credentialHeaderEntries(baseline.fact)
    .filter(([name]) => want !== '' && name.trim().toLowerCase() === want)
    .map(([, value]) => carriedToken(c, value))
  const tokens: string[] = []
  for (const t of carried) {
    if (t.kind === 'ambiguous') return 'alg_none_baseline_unwitnessed'
    if (t.kind === 'token') tokens.push(t.token)
  }
  const jws = tokens.map(readJws)
  if (jws.some(j => j !== null && !j.signed)) return 'alg_none_baseline_unsigned'
  if (jws.some(j => j === null)) return 'alg_none_baseline_unwitnessed'
  if (jws.length > 0) return null
  const custody = baseline.fact.wireAuthCustody
  const atoms: unknown = custody === null ? null : custody.wireCredentialAtoms
  if (!Array.isArray(atoms)) return 'alg_none_baseline_unattested'
  const inCarrier = (atoms as readonly unknown[]).some(a => {
    if (typeof a !== 'object' || a === null) return true // a malformed sealed atom witnesses nothing: fail closed
    const { carrier, name } = a as { readonly carrier?: unknown; readonly name?: unknown }
    return (
      typeof carrier !== 'string' || typeof name !== 'string' || atomInCarrier(c, carrier, name)
    )
  })
  return inCarrier ? 'alg_none_baseline_unattested' : null
}

/** The forged token's JOSE structure witnesses the declared technique (`alg_none`: also against a baseline JWS). */
function techniqueGap(
  forgery: HostForgery,
  carrier: WireJwtCarrier,
  baseline: CustodyArm | null,
): string | null {
  const t = forgery.technique
  const jws = readJws(forgery.token)
  switch (t) {
    case 'unverified_signature':
      return jws?.signed ? null : 'tamper_kind_unwitnessed'
    case 'cross_issuer':
    case 'tampered_claim':
      return jws?.signed && jws.claimsObject ? null : 'tamper_kind_unwitnessed'
    case 'alg_none':
      if (!jws?.unsecured || !forgery.token.endsWith('.')) return 'tamper_kind_unwitnessed'
      // No cited baseline: `jwtForgeryGate` refuses it last, after every other custody gap keeps its own reason.
      return baseline === null ? null : baselineSignedGap(carrier, baseline)
    case 'alg_confusion':
    case 'signature_stripped':
      return null
    default: {
      // A replayed capsule may carry a technique this kernel does not know: refused, never thrown or waved through.
      const unknown: never = t
      void unknown
      return 'technique_unknown'
    }
  }
}

/**
 * An arm's sealed planes as an `unauthControlDenied` exchange (`null`: a lossy, truncated or unobserved body). `rank`
 * is its position in that two-arm re-seal (the control is cited before the probe), never the raw exchange `seq`.
 */
function sealExchangeOf(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  rank: number,
): ProtocolStateSealExchange | null {
  const requestBody = sealedBodyText(p.view, arm.ref, 'request')
  const responseBody = sealedBodyText(p.view, arm.ref, 'response')
  if (requestBody === null || responseBody === null) return null
  const f = arm.fact
  return {
    exchangeId: f.exchangeId,
    seq: rank,
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    status: f.status,
    requestHeaders: f.requestHeaders,
    requestBody,
    responseHeaders: f.responseHeaders,
    responseBody,
  }
}

/** A sealed wire auth denial whose status is itself `401` / `403` (no redirect stands in for it). */
const deniedStatusOnWire = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  deniedOnWire(p, arm) && outcomeIsAuthDenial(foldStatus(arm.fact.status))

/** Wire auth denial; a non-`401`/`403` one only when parity-bound and leak-free against the accepted probe. */
function deniedLeakFree(p: FactEvidenceProjection, ctl: CustodyArm, probe: CustodyArm): boolean {
  if (!deniedOnWire(p, ctl)) return false
  if (outcomeIsAuthDenial(foldStatus(ctl.fact.status))) return true
  const [c, r] = [sealExchangeOf(p, ctl, 0), sealExchangeOf(p, probe, 1)]
  return c !== null && r !== null && unauthControlDenied(c, r, null, 'invalid_credential')
}

/** The forged probe, its carrier atom and (a private-leaf read) the baseline plus the arms withheld from its leaf. */
export interface JwtForgeryGateInput {
  readonly probe: CustodyArm
  readonly carrier: WireJwtCarrier
  readonly forgery: HostForgery
  readonly probeAtom: readonly [string, string]
  /** The credential-free `anon_denied` control the evaluator discharged (`null`: another authn control kind). */
  readonly anon: CustodyArm | null
  readonly baseline: CustodyArm | null
  readonly withheld: readonly CustodyArm[] | null
}

/** First forgery-custody gap of a discharged `jwt_oauth_bypass` spec, or `null` (the forgery is witnessed). */
export function jwtForgeryGate(
  p: FactEvidenceProjection,
  g: JwtForgeryGateInput,
): CausalAdapterFail | null {
  const fam = 'jwt_oauth_bypass'
  const { probe, forgery, probeAtom } = g
  const miss = (reason: string) =>
    adapterMiss('causal_boundary_uncontrolled', fam, reason, 'host_forge_credential')
  // A replayed capsule may predate the custody fields: anything but whole served-JWS custody fails closed.
  const c: JwtTokenCustody | undefined = forgery.custody
  if (
    typeof c !== 'object' ||
    c === null ||
    c.kind !== 'served_jws_digests' ||
    !Array.isArray(c.digests)
  )
    return miss('token_custody_unobserved')
  const digest = sha256Hex(forgery.token)
  if (c.digests.some(d => typeof d !== 'string' || d.toLowerCase() === digest))
    return miss('probe_token_target_served')
  const gap = techniqueGap(forgery, g.carrier, g.baseline)
  if (gap !== null) return miss(gap)
  if (g.anon === null || !deniedStatusOnWire(p, g.anon)) return miss('anon_control_not_auth_denied')
  const ctl =
    typeof forgery.invalidControl === 'string' ? sealedArmById(p, forgery.invalidControl) : null
  if (ctl === null || ctl.fact.exchangeId === probe.fact.exchangeId)
    return adapterMiss(
      'causal_spec_malformed',
      fam,
      'invalid_control_unsealed',
      'cite_projected_arms',
    )
  const atoms = credentialHeaderEntries(ctl.fact)
  const [name, value] = atoms[0] ?? ['', '']
  const garbage =
    atoms.length === 1 &&
    name.trim().toLowerCase() === probeAtom[0].trim().toLowerCase() &&
    value.trim() !== '' &&
    value.trim() !== probeAtom[1].trim() &&
    !value.includes(forgery.token) &&
    probeCredentialCustodyOf(p, ctl).kind !== 'host_issued'
  if (!garbage) return miss('invalid_control_not_garbage')
  const ctlBody = sealedBodyText(p.view, ctl.ref, 'request')
  const sameRequest =
    ctl.fact.method === probe.fact.method &&
    ctl.fact.origin === probe.fact.origin &&
    ctl.fact.pathAndQuery === probe.fact.pathAndQuery &&
    ctlBody !== null &&
    ctlBody === sealedBodyText(p.view, probe.ref, 'request') &&
    nonCredHeadersMatch(ctl.fact, probe.fact)
  if (!sameRequest) return miss('invalid_control_unbound')
  // 2B-Pre-2k2: a private leaf is one the invalid credential was never served either.
  if (g.withheld !== null && !g.withheld.some(w => w.fact.exchangeId === ctl.fact.exchangeId))
    return miss('invalid_control_not_withheld')
  if (!deniedLeakFree(p, ctl, probe)) return miss('invalid_control_not_auth_denied')
  // `alg_none` forges only against a cited genuine baseline: without one the gate never vouches (fail closed).
  return forgery.technique === 'alg_none' && g.baseline === null
    ? adapterMiss(
        'causal_boundary_uncontrolled',
        fam,
        'alg_none_baseline_uncited',
        'cite_projected_arms',
      )
    : null
}
