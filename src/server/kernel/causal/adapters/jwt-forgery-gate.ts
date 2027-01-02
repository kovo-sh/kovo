/**
 * P2-2B-2: the `jwt_oauth_bypass` forgery gate (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist).
 * `adaptJwtOauthBypass` (`./auth-lifecycle-causal-adapter.ts`) runs it only on an evaluator-discharged spec, so every
 * evaluator miss keeps its own typed reason. It owns the token custody of the retired `protocol-state-jwt.ts` oracle:
 *  - served-JWS custody: the forged JWS is none the target served in the round (`servedJwsDigests`);
 *  - JOSE witness ({@link ForgedJws}, read off the token alone): a compact JWS naming a signing algorithm, or an
 *    unsecured one (`alg: none`, empty signature segment) against a genuine baseline whose JWS in the same carrier is
 *    signed (an unsigned baseline makes `alg: none` the app's own scheme, never a forgery). The label an older capsule
 *    recorded can only narrow that reading, never widen it;
 *  - the credential-free `anon_denied` control is a wire `401` / `403` (the legacy oracle's `unauth_control_not_denied`
 *    floor): never an auth-sink redirect (a cross-origin non-OAuth or relative sub-resource `login` an optional-auth
 *    public route serves anonymous callers), a hide-existence `404` or a `5xx`;
 *  - the invalid-credential control: the host's garbage token in the same carrier atom on the same request, no persona
 *    behind it, withheld from a private-leaf read, and auth-denied on the wire. A denial that is not `401` / `403` (an
 *    auth-sink redirect) counts only when `unauthControlDenied` proves it parity-bound and leak-free against the
 *    accepted probe: an encoded `Location` leak, a relative sub-resource `login`, or a cross-origin non-OAuth sink
 *    never vouches for the route. C-44: a query / body slot control is byte-identical outside the slot and carries no
 *    credential header; U-20a: its redirect is judged by the same proof, with the probe's own value in the slot.
 * CC0405-D3: every round cites a genuine baseline ({@link baselineGenuine}), and the credential-free control may be a
 * served guest view only when it withholds the registered canary the effect witnesses (`guestWithheld`).
 * No cookie rides beside the forged token: a server may fall back to any cookie once a
 * well-formed token fails verification, and a malformed-token control never shows that it does not.
 */
import type { ProtocolStateSealExchange } from '../../evidence-view/types.ts'
import { sha256Hex } from '../../support/oob-custody-trigger.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../../support/request-credentials.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  slotRequestOf,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { unauthControlDenied } from '../../support/unauth-denial-parity.ts'
import {
  isRequestSlot,
  jwsIn,
  readJws,
  readRequestSlot,
  type HeaderJwtCarrier,
  type JwtWireCarrier,
  type RequestSlotCarrier,
} from '../../support/jwt-wire-carrier.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import { probeCredentialCustodyOf } from '../credential-custody.ts'
import { guestWithheld } from '../neg-control.ts'
import {
  adapterMiss,
  assertNever,
  sealedArmById,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'
import { deniedOnWire } from './temporal-revocation-adapter.ts'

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
      /** Live rounds always arm `token_derived`; every other value is a recorded capsule's label, and only narrows. */
      readonly technique:
        | 'token_derived'
        | 'alg_confusion'
        | 'alg_none'
        | 'signature_stripped'
        | LegacyJwtTamperKind
      readonly token: string
      readonly custody: JwtTokenCustody
      /** The host's invalid-credential control (sealed exchange id): the same request, a garbage token in the carrier. */
      readonly invalidControl: string
    }
  | { readonly kind: 'model_supplied' }

type HostForgery = Extract<WireJwtForgery, { readonly kind: 'host_forged' }>

/** The exact header line a header carrier puts the forged token on (one atom, nothing beside it). */
export function carrierLine(c: HeaderJwtCarrier, token: string): readonly [string, string] {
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
function tokenInCarrier(c: HeaderJwtCarrier, value: string): string | null {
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

/**
 * CC0405-D3: the round's baseline is a genuine credential's served request on the probe's origin: the broker attached a
 * persona's credential, or the server minted the one it carries. Any whole `2xx` serves (a bodiless write has no payload);
 * a partial one (`206`, `207`, data beside errors) does not.
 */
export function baselineGenuine(
  p: FactEvidenceProjection,
  baseline: CustodyArm,
  probe: CustodyArm,
): boolean {
  const custody = probeCredentialCustodyOf(p, baseline).kind
  const served = foldSealedOutcome(p.view, baseline.ref)
  return (
    p.owns(baseline) &&
    baseline.fact.exchangeId !== probe.fact.exchangeId &&
    baseline.fact.origin === probe.fact.origin &&
    (custody === 'host_issued' || custody === 'server_minted') &&
    served.kind === 'ok' &&
    served.payload !== 'partial' &&
    p.view.read(p.view.status(baseline.ref)) !== 206
  )
}

/** The baseline's reading of one credential header in the carrier's position: no token, an ambiguous one, or one token. */
type CarriedToken =
  | { readonly kind: 'absent' }
  | { readonly kind: 'ambiguous' }
  | { readonly kind: 'token'; readonly token: string }

function carriedToken(c: HeaderJwtCarrier, value: string): CarriedToken {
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
function atomInCarrier(c: HeaderJwtCarrier, carrier: string, name: string): boolean {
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

/** The host's whole-value header scrub (`redactHeaders`): only the sealed custody atom still says what rode there. */
const SCRUBBED_VALUE = '[redacted]'
const BEARER: HeaderJwtCarrier = { kind: 'authorization_bearer' }

/** The baseline's recorded credential header values in the carrier's position. */
const carrierValues = (c: HeaderJwtCarrier, baseline: CustodyArm): readonly string[] => {
  const want = carrierLine(c, '')[0]
  return credentialHeaderEntries(baseline.fact)
    .filter(([name]) => want !== '' && name.trim().toLowerCase() === want)
    .map(([, value]) => value)
}

/** The baseline's sealed custody atoms in the carrier's position (`null`: unattested custody). */
const carrierAtoms = (c: HeaderJwtCarrier, baseline: CustodyArm) =>
  baseline.fact.wireAuthCustody?.wireCredentialAtoms.filter(a =>
    atomInCarrier(c, a.carrier, a.name),
  ) ?? null

/**
 * The genuine baseline carried an unsecured JWS anywhere: the app may authenticate by it, so `alg: none` may be its own
 * scheme, whatever else rode beside it. Read off the sealed stamp of every header, cookie and query atom.
 */
const isStampedUnsecured = (baseline: CustodyArm): boolean =>
  (baseline.fact.wireAuthCustody?.wireCredentialAtoms ?? []).some(
    a => a.jwsCustody === 'unsecured_jws',
  )

/** The same rule on the readable credential headers, whose atoms an older recording never stamped. */
const showsUnsecuredJws = (baseline: CustodyArm): boolean =>
  credentialHeaderEntries(baseline.fact)
    .flatMap(([, value]) => jwsIn(value).map(readJws))
    .some(j => j !== null && j.unsecured !== null && !j.signed)

/**
 * Why the baseline's `Authorization` credential cannot be read off the recorded plane (`null`: it is readable, or none
 * rode). Its stamp vouches for a forgery in that same header only, so a request slot refuses on this gap.
 */
function scrubbedAuthorizationGap(baseline: CustodyArm): string | null {
  const values = carrierValues(BEARER, baseline)
  if (values.some(v => v.trim() === SCRUBBED_VALUE)) return 'alg_none_baseline_unwitnessed'
  const isUnrecorded = values.length === 0 && (carrierAtoms(BEARER, baseline)?.length ?? 0) > 0
  return isUnrecorded ? 'alg_none_baseline_unattested' : null
}

/**
 * `alg_none` forges only against a genuine baseline whose own credential in the carrier is a signed JWS (legacy
 * `witnessesKind`: `!b || isSigned(b)`), so the baseline's carrier plane must be fully witnessed (fail closed):
 *  - every readable baseline credential header in the carrier's position reads one compact JWS, and every such JWS is
 *    signed (an unsigned one makes `alg: none` the app's own scheme; an opaque or ambiguous one witnesses nothing);
 *  - a credential the broker scrubbed (`[redacted]`, or an atom whose header the recorded plane never shows) is read off
 *    the `jwsCustody` stamp of every sealed atom in the same carrier: only all `signed_jws` is a signed baseline;
 *    `non_jws` (an older recording too) witnesses nothing;
 *  - a baseline that carried no credential there (a host-issued session, or a bearer beside a cookie or custom-header
 *    forgery) confirms only when the sealed broker wire-auth custody attests it. An unsecured one anywhere is refused
 *    before this ({@link isStampedUnsecured}), so a scrubbed bearer there hides no scheme of its own.
 */
function headerBaselineSignedGap(c: HeaderJwtCarrier, baseline: CustodyArm): string | null {
  const values = carrierValues(c, baseline)
  const readable = values.filter(v => v.trim() !== SCRUBBED_VALUE)
  const isScrubbed = readable.length < values.length
  const tokens: string[] = []
  for (const t of readable.map(v => carriedToken(c, v))) {
    if (t.kind === 'ambiguous') return 'alg_none_baseline_unwitnessed'
    if (t.kind === 'token') tokens.push(t.token)
  }
  const jws = tokens.map(readJws)
  if (jws.some(j => j !== null && !j.signed)) return 'alg_none_baseline_unsigned'
  if (jws.some(j => j === null)) return 'alg_none_baseline_unwitnessed'
  if (jws.length > 0 && !isScrubbed) return null
  const unread = isScrubbed ? 'alg_none_baseline_unwitnessed' : 'alg_none_baseline_unattested'
  const atoms = carrierAtoms(c, baseline)
  if (atoms === null) return unread
  // A scrubbed `Cookie` line names no cookie, so an atom-free one carried none of this name; any other scrubbed header
  // is the carrier itself and must have its atom.
  if (atoms.length === 0) return isScrubbed && c.kind !== 'cookie' ? unread : null
  // The `authorization` stamp is read behind `Bearer `: it says nothing of a bare token in that header.
  const isCarrierStamp = c.kind !== 'custom_header' || carrierLine(c, '')[0] !== 'authorization'
  return isCarrierStamp && atoms.every(a => a.jwsCustody === 'signed_jws') ? null : unread
}

/**
 * C-44: the `alg_none` baseline of a request-slot forgery. The slot's own baseline token must be a signed JWS (an absent
 * slot is observed absent), and the baseline's `Authorization` plane and every JWS it carries in any other credential
 * header are held to the header rule too: the app's own unsecured scheme may ride there instead. A scrubbed
 * `Authorization` is another carrier's credential, so its stamp never vouches for the slot.
 */
function slotBaselineSignedGap(
  p: FactEvidenceProjection,
  c: RequestSlotCarrier,
  baseline: CustodyArm,
): string | null {
  const own = readRequestSlot(c, slotRequestOf(p, baseline))
  if (own.kind === 'ambiguous') return 'alg_none_baseline_unwitnessed'
  const slot = own.kind === 'token' ? readJws(own.token) : null
  if (own.kind === 'token' && slot === null) return 'alg_none_baseline_unwitnessed'
  const headers = credentialHeaderEntries(baseline.fact).flatMap(([, v]) => jwsIn(v).map(readJws))
  if ([slot, ...headers].some(j => j !== null && !j.signed)) return 'alg_none_baseline_unsigned'
  return scrubbedAuthorizationGap(baseline) ?? headerBaselineSignedGap(BEARER, baseline)
}

/**
 * What the forged token's own JOSE header makes it, never a script label: a JWS naming a signing algorithm (its
 * signature is forged or stripped), or an unsecured JWS (`alg: none`), a forgery only against the genuine baseline
 * whose carrier plane shows the app signs its tokens. No arm holds an unsecured JWS without that baseline.
 */
export type ForgedJws =
  | { readonly kind: 'signed' }
  | { readonly kind: 'unsecured'; readonly signedBaseline: CustodyArm }

const BASELINE_UNCITED = 'alg_none_baseline_uncited'

/**
 * The one constructor of {@link ForgedJws}, or the named gap of a token that is no forgery witness. `baseline` is a read's
 * own (`null`: a write, whose baseline is another request and says nothing about the probed route's token scheme).
 */
function forgedJwsOf(
  p: FactEvidenceProjection,
  token: string,
  carrier: JwtWireCarrier,
  baseline: CustodyArm | null,
): ForgedJws | string {
  const jws = readJws(token)
  // Not a compact JWS, or a non-canonical segment (`unsecured: null`): a re-spelled served token witnesses nothing.
  if (jws === null || jws.unsecured === null) return 'tamper_kind_unwitnessed'
  if (!jws.unsecured) return { kind: 'signed' }
  if (!token.endsWith('.')) return 'tamper_kind_unwitnessed'
  if (baseline === null) return BASELINE_UNCITED
  if (isStampedUnsecured(baseline)) return 'alg_none_baseline_unsigned'
  const gap = isRequestSlot(carrier)
    ? slotBaselineSignedGap(p, carrier, baseline)
    : headerBaselineSignedGap(carrier, baseline)
  if (gap !== null) return gap
  if (showsUnsecuredJws(baseline)) return 'alg_none_baseline_unsigned'
  return { kind: 'unsecured', signedBaseline: baseline }
}

/** The narrower JOSE shape a recorded label claimed (`null`: the token shows it, or the label claims nothing). */
function recordedLabelGap(forgery: HostForgery): string | null {
  const t = forgery.technique
  const jws = readJws(forgery.token)
  switch (t) {
    case 'token_derived':
    case 'alg_confusion':
    case 'signature_stripped':
      return null
    case 'unverified_signature':
      return jws?.signed ? null : 'tamper_kind_unwitnessed'
    case 'cross_issuer':
    case 'tampered_claim':
      return jws?.signed && jws.claimsObject ? null : 'tamper_kind_unwitnessed'
    case 'alg_none':
      return jws?.unsecured ? null : 'tamper_kind_unwitnessed'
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
 *
 * U-20a: `sentAs` is the arm whose target and body the exchange states. For a slot control it is the probe, so the
 * exact-target parity compares everything but the slot ({@link slotInvalidControlGap} proved the rest byte-identical).
 * A `Content-Length` is restated with the body, and only when it states the arm's own: any other one is a framing fault
 * (`null`), also when it happens to state the probe's body.
 */
function sealExchangeOf(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  rank: number,
  sentAs: CustodyArm,
): ProtocolStateSealExchange | null {
  const ownBody = sealedBodyText(p.view, arm.ref, 'request')
  const requestBody = sealedBodyText(p.view, sentAs.ref, 'request')
  const responseBody = sealedBodyText(p.view, arm.ref, 'response')
  if (ownBody === null || requestBody === null || responseBody === null) return null
  const f = arm.fact
  const byteLength = (text: string) => String(new TextEncoder().encode(text).length)
  const isLength = (name: string) => name.toLowerCase() === 'content-length'
  const headers = Object.entries(f.requestHeaders)
  const isRestated = ownBody !== requestBody
  if (isRestated && headers.some(([n, v]) => isLength(n) && v !== byteLength(ownBody))) return null
  const requestHeaders = Object.fromEntries(
    headers.map(([n, v]) => [n, isRestated && isLength(n) ? byteLength(requestBody) : v]),
  )
  return {
    exchangeId: f.exchangeId,
    seq: rank,
    origin: f.origin,
    method: f.method,
    pathAndQuery: sentAs.fact.pathAndQuery,
    status: f.status,
    requestHeaders,
    requestBody,
    responseHeaders: f.responseHeaders,
    responseBody,
  }
}

/** A sealed wire auth denial whose status is itself `401` / `403` (no redirect stands in for it). */
const deniedStatusOnWire = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  deniedOnWire(p, arm) && outcomeIsAuthDenial(foldStatus(arm.fact.status))

/**
 * Wire auth denial of an invalid control already bound to the probe's request; a non-`401`/`403` one only when
 * parity-bound and leak-free against the accepted probe.
 */
function deniedLeakFree(
  p: FactEvidenceProjection,
  carrier: JwtWireCarrier,
  ctl: CustodyArm,
  probe: CustodyArm,
): boolean {
  if (!deniedOnWire(p, ctl)) return false
  if (outcomeIsAuthDenial(foldStatus(ctl.fact.status))) return true
  const c = sealExchangeOf(p, ctl, 0, isRequestSlot(carrier) ? probe : ctl)
  const r = sealExchangeOf(p, probe, 1, probe)
  return c !== null && r !== null && unauthControlDenied(c, r, null, 'invalid_credential')
}

type InvalidControlGap = 'invalid_control_not_garbage' | 'invalid_control_unbound'

/** The control is the probe's request with one never-issued garbage value in the carrier's header atom. */
function headerInvalidControlGap(
  p: FactEvidenceProjection,
  carrier: HeaderJwtCarrier,
  token: string,
  ctl: CustodyArm,
  probe: CustodyArm,
): InvalidControlGap | null {
  const [wantName, wantValue] = carrierLine(carrier, token)
  const atoms = credentialHeaderEntries(ctl.fact)
  const [name, value] = atoms[0] ?? ['', '']
  const garbage =
    atoms.length === 1 &&
    name.trim().toLowerCase() === wantName &&
    value.trim() !== '' &&
    value.trim() !== wantValue &&
    !value.includes(token) &&
    probeCredentialCustodyOf(p, ctl).kind !== 'host_issued'
  if (!garbage) return 'invalid_control_not_garbage'
  const ctlBody = sealedBodyText(p.view, ctl.ref, 'request')
  const sameRequest =
    ctl.fact.method === probe.fact.method &&
    ctl.fact.origin === probe.fact.origin &&
    ctl.fact.pathAndQuery === probe.fact.pathAndQuery &&
    ctlBody !== null &&
    ctlBody === sealedBodyText(p.view, probe.ref, 'request') &&
    nonCredHeadersMatch(ctl.fact, probe.fact)
  return sameRequest ? null : 'invalid_control_unbound'
}

/** C-44: the control is the probe's request, byte-identical outside the slot, with a garbage value in the slot. */
function slotInvalidControlGap(
  p: FactEvidenceProjection,
  carrier: RequestSlotCarrier,
  token: string,
  ctl: CustodyArm,
  probe: CustodyArm,
): InvalidControlGap | null {
  const [c, q] = [ctl, probe].map(a => readRequestSlot(carrier, slotRequestOf(p, a)))
  const garbage =
    c?.kind === 'token' &&
    c.token.trim() !== '' &&
    !c.token.includes(token) &&
    credentialHeaderEntries(ctl.fact).length === 0 &&
    probeCredentialCustodyOf(p, ctl).kind === 'credential_absent'
  if (!garbage) return 'invalid_control_not_garbage'
  const sameRequest =
    q?.kind === 'token' &&
    c.frame === q.frame &&
    ctl.fact.method === probe.fact.method &&
    ctl.fact.origin === probe.fact.origin &&
    nonCredHeadersMatch(ctl.fact, probe.fact)
  return sameRequest ? null : 'invalid_control_unbound'
}

/** The forged probe, its carrier, its genuine baseline and (a private-leaf read) the arms withheld from its leaf. */
export interface JwtForgeryGateInput {
  readonly probe: CustodyArm
  readonly carrier: JwtWireCarrier
  readonly forgery: HostForgery
  /** The credential-free `anon_denied` control the evaluator discharged (`null`: another authn control kind). */
  readonly anon: CustodyArm | null
  readonly baseline: CustodyArm
  /** The private-leaf read's withheld arms (`null`: a write, whose baseline is another request). */
  readonly withheld: readonly CustodyArm[] | null
  /** CC0405-D3: the registered canary that read witnesses (`null`: none, so the anonymous control must be denied). */
  readonly canary: string | null
}

const fam = 'jwt_oauth_bypass'
const miss = (reason: string): CausalAdapterFail =>
  adapterMiss('causal_boundary_uncontrolled', fam, reason, 'host_forge_credential')
const uncited = (reason: string): CausalAdapterFail =>
  adapterMiss('causal_boundary_uncontrolled', fam, reason, 'cite_projected_arms')

/** First forgery-custody gap of a discharged `jwt_oauth_bypass` spec, or `null` (the forgery is witnessed). */
export function jwtForgeryGate(
  p: FactEvidenceProjection,
  g: JwtForgeryGateInput,
): CausalAdapterFail | null {
  const forged = forgedJwsOf(p, g.forgery.token, g.carrier, g.withheld === null ? null : g.baseline)
  const gap = forgeryControlGap(p, g, forged)
  if (gap !== null) return gap
  if (!baselineGenuine(p, g.baseline, g.probe)) return miss('baseline_not_genuine')
  // An unsecured JWS forges only against a cited genuine baseline: without one the gate never vouches (fail closed).
  return typeof forged === 'string' ? uncited(forged) : null
}

/**
 * CC0405-D3: why a discharged write that cites no baseline is refused, always: any other custody gap keeps its own reason,
 * an unsecured token the narrower one (`alg: none` may be the app's own scheme), else the baseline itself is missing.
 */
export function unbaselinedForgeryMiss(
  p: FactEvidenceProjection,
  g: Omit<JwtForgeryGateInput, 'baseline'>,
): CausalAdapterFail {
  const forged = forgedJwsOf(p, g.forgery.token, g.carrier, null)
  return (
    forgeryControlGap(p, g, forged) ??
    uncited(typeof forged === 'string' ? forged : 'baseline_uncited')
  )
}

/** The gaps no baseline decides: served-token custody, the token's own shape, and both denied controls. */
function forgeryControlGap(
  p: FactEvidenceProjection,
  g: Omit<JwtForgeryGateInput, 'baseline'>,
  forged: ForgedJws | string,
): CausalAdapterFail | null {
  const { probe, forgery, carrier } = g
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
  const labelGap = recordedLabelGap(forgery)
  if (labelGap !== null) return miss(labelGap)
  // An uncited baseline is refused last, so every other custody gap keeps its own reason.
  if (typeof forged === 'string' && forged !== BASELINE_UNCITED) return miss(forged)
  const { anon, canary } = g
  // A served anonymous control is a guest view only against a registered canary; without one it must be denied.
  const isGuestView = (a: CustodyArm) => canary !== null && guestWithheld(p, a, probe, canary)
  if (anon === null || !(deniedStatusOnWire(p, anon) || isGuestView(anon)))
    return miss('anon_control_not_auth_denied')
  const ctl =
    typeof forgery.invalidControl === 'string' ? sealedArmById(p, forgery.invalidControl) : null
  if (ctl === null || ctl.fact.exchangeId === probe.fact.exchangeId)
    return adapterMiss(
      'causal_spec_malformed',
      fam,
      'invalid_control_unsealed',
      'cite_projected_arms',
    )
  const unbound = isRequestSlot(carrier)
    ? slotInvalidControlGap(p, carrier, forgery.token, ctl, probe)
    : headerInvalidControlGap(p, carrier, forgery.token, ctl, probe)
  if (unbound !== null) return miss(unbound)
  // 2B-Pre-2k2: a private leaf is one the invalid credential was never served either.
  if (g.withheld !== null && !g.withheld.some(w => w.fact.exchangeId === ctl.fact.exchangeId))
    return miss('invalid_control_not_withheld')
  return deniedLeakFree(p, carrier, ctl, probe) ? null : miss('invalid_control_not_auth_denied')
}
