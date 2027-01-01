/**
 * P2-2B-Pre-2h: the causal `jwt_oauth_bypass` host producer (`layer: verify`). The host assembles the id-addressed
 * `JwtOauthBypassCausalRequest` from the round's role-tagged arms and its own wire facts; the kernel's
 * `evaluateCausalProof` (`settleCausalProofRequest` -> `adaptJwtOauthBypass` over the causal evaluator) settles it
 * (P2-2B-2: the ONLY verdict source of a `jwt_oauth_bypass` round; no legacy sub-oracle remains):
 *  - the forgery (the kernel reads signed / unsecured off the token, never off a script label): the exact token the probe's single
 *    representable carrier atom (`Authorization: Bearer`, one cookie pair, 2B-Pre-2k2 the one custom header whose whole
 *    value is the attested JWS, or C-44 the one query / form / JSON body slot holding it) put on the wire, bound to the broker's attested probe JWS by its SHA-256, plus
 *    the target-issued JWS digests of the round and the run (`served_jws_digests` custody);
 *  - the invalid-credential control: the round's garbage-token `control` arm (the kernel binds it to the probe);
 *  - the `anon_denied` negative control: the round's credential-free `unauthControl` arm;
 *  - the probe's bounded effect: a write carrying exactly one host delta mint (`typedDeltaEffectOf`; a write without
 *    one is the named miss `delta_mint_missing`), or (2B-Pre-2k2) a read probe's `baseline_private_leaf_read` of the
 *    `baseline` arm, withheld from both denied controls. The shared protocol decoder, never the HTTP method, classes the
 *    probe (a `POST /graphql` query is a read), exactly as the kernel's `privateLeafStage` re-checks it;
 *  - the probe's JWS header custody (S3-D): a token under any non-shaping header name is that round's credential atom;
 *  - header repetition seals: a case-folded repeated request header on the probe or the control is ambiguous (a
 *    first-wins server may read the other copy), so no carrier is derived from it.
 *  - the genuine baseline (CC0405-D3, required): a read cites it inside its effect, a write beside it;
 *  - companion cookies (CC0405-D3) beside the token, only when the invalid-credential control sends the identical ones
 *    (the kernel judges the ablation). The live broker sends no script-set `Cookie` and the arm custody refuses a jar
 *    one, so a host that ever opens either path must first refuse a cookie any earlier round of the run was issued;
 *  - the baseline persona's registered canary (CC0405-D3) where a JSON leaf behind a denied anonymous control cannot
 *    witness the read: an HTML page, or an optional-auth route that serves guests a `200`.
 * Every producer miss is an explicit `unarmed` reason (the round is refused, never confirmed); only the kernel settles.
 * OPUS56 E1a: every settlement captures the run's host-signed mock IdP issuance ledger (`core.planeCaptures`
 * `oidc` plane) and counts a captured read as `coding_prove.causal_jwt.idp_issuance.<label>`; a run with no
 * ext host emits no counter (unchanged). The capture is not yet a kernel input.
 */
import { createHash } from 'node:crypto'
import type { NonShapingHeaderName } from '../../boundary/transport/broker-wire-custody.ts'
import {
  type CarrierPlane,
  carrierPlaneOf,
  sameCompanions,
} from '../../kernel/causal/adapters/jwt-forgery-gate.ts'
import type { CausalProofFacadeResult, JwtOauthBypassCausalRequest } from '../../kernel/index.ts'
import { readBodyJson } from '../../kernel/support/json-leaves.ts'
import {
  type HeaderJwtCarrier,
  jwsIn,
  readRequestSlot,
  requestSlotJws,
  type SlotRequest,
} from '../../kernel/support/jwt-wire-carrier.ts'
import { headerCI } from '../../core/http/header-read.ts'
import {
  captureIdpIssuanceLedger,
  idpIssuanceReadLabel,
} from '../../runtime/lab/ext-oidc-issuance-ledger.ts'
import { requestMediaTypeOf } from '../inline/race-twin-request-identity.ts'
import {
  type CausalArming,
  type CausalSettlement,
  otherLedgerWrites,
  settleCausalArming,
  unarmed,
} from './causal/producer-kit.ts'
import {
  type CausalDeltaEffectRound,
  type TypedDeltaUnarmedReason,
  typedDeltaEffectOf,
} from './prove-causal-temporal-producer.ts'
import { requestBodyViewOf } from './prove-csrf-request-view.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { isReadOperationRequest } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'

/**
 * The round's cited `jwt_oauth_bypass` arms (each a distinct recorded exchange of the round). A write probe's request
 * never cites the legacy `baseline` (a served baseline write stays in `otherWrites`, the kernel's quiet window); a read
 * probe's private-leaf effect cites it as the host-issued read whose leaf the forgery re-serves.
 */
export interface JwtCausalArms {
  readonly baseline: RecordedRoundExchange
  readonly invalidControl: RecordedRoundExchange
  readonly unauthControl: RecordedRoundExchange
  readonly probe: RecordedRoundExchange
}

/** The broker's secret-free token custody the producer binds: the probe's attested JWS and the served digests. */
export interface JwtCausalCustody {
  /** SHA-256 (hex) of the probe's single attested compact JWS (`null`: none or ambiguous: an opaque credential). */
  readonly probeJwsSha256: string | null
  /** The header that carried the probe's attested JWS (`null`: none did; the token rides the query or body). */
  readonly probeJwsHeader: NonShapingHeaderName | null
  readonly servedJwsDigests: readonly string[]
  /** CC0405-D3: every canary the host minted for, or seeded with, the baseline's own persona. */
  readonly ownerCanaries: readonly string[]
}

/** One recorded exchange's raw request as the kernel's JWT slot reading (a body recorded without its wire text: unread). */
export const slotRequestOf = (ex: RecordedRoundExchange): SlotRequest => ({
  pathAndQuery: ex.pathAndQuery,
  mediaType: requestMediaTypeOf(ex.requestHeaders),
  body: ex.requestBody ?? (requestBodyViewOf(ex).kind === 'empty' ? '' : null),
})

/**
 * C-44: the SHA-256 of the one distinct compact JWS the probe carried across its credential headers (`headerJwsSha256`,
 * broker-attested), query and body; `null` when it carried none, or two distinct ones the server may choose between.
 */
export function probeJwsSha256Of(
  probe: RecordedRoundExchange,
  headerJwsSha256: string | null,
): string | null {
  const distinct = new Set(requestSlotJws(slotRequestOf(probe)).map(j => sha256Hex(j.token)))
  if (headerJwsSha256 !== null) distinct.add(headerJwsSha256)
  const [only] = distinct
  return distinct.size === 1 ? (only ?? null) : null
}

/**
 * recall-7518d9b6b9: whether the probe carries two distinct JWS across its headers, query and body (a forged header
 * token beside a signed share link). A secure app that only shape-checks the one and authenticates the other answers
 * every arm exactly like a vulnerable one, so no such round is armed; the same round without the other JWS decides it.
 */
const carriesSecondJws = (probe: RecordedRoundExchange): boolean =>
  new Set([
    ...requestSlotJws(slotRequestOf(probe)).map(j => j.token),
    ...Object.values(probe.requestHeaders).flatMap(jwsIn),
  ]).size > 1

/** Why the probe's token rides no single representable carrier atom. */
type CarrierMiss = 'carrier_ambiguous' | 'carrier_unrepresentable'

/** Why a `jwt_oauth_bypass` round arms no request. */
export type JwtCausalUnarmedReason =
  | TypedDeltaUnarmedReason
  | CarrierMiss
  | 'header_name_repeated'
  | 'delta_mint_missing'
  | 'role_arms_not_distinct'
  | 'probe_token_not_attested_jws'
  | 'second_jws_in_request'

/** The causal arming of one round: a named producer miss, or the kernel request. */
export type JwtCausalArming = CausalArming<JwtCausalUnarmedReason, JwtOauthBypassCausalRequest>

type LedgerExchange = ReturnType<typeof roundFactExchanges>[number]

type Carried = Pick<JwtOauthBypassCausalRequest, 'carrier'> & { readonly token: string }

const sha256Hex = (s: string): string => createHash('sha256').update(s).digest('hex')
const BEARER = 'Bearer '

const repeatsHeaderName = (ex: RecordedRoundExchange): boolean => {
  const names = Object.keys(ex.requestHeaders).map(k => k.trim().toLowerCase())
  return new Set(names).size !== names.length
}

/** C-44: the one query / form / JSON body slot whose whole value is the attested JWS (a repeated key is ambiguous). */
function slotToken(probe: RecordedRoundExchange, jwsSha256: string | null): Carried | CarrierMiss {
  const request = slotRequestOf(probe)
  const hits = requestSlotJws(request).filter(j => sha256Hex(j.token) === jwsSha256)
  const [hit] = hits
  if (hits.length > 1) return 'carrier_ambiguous'
  if (hit === undefined || hit.carrier === null) return 'carrier_unrepresentable'
  const slot = readRequestSlot(hit.carrier, request)
  return slot.kind === 'token' && slot.token === hit.token
    ? { carrier: hit.carrier, token: hit.token }
    : 'carrier_ambiguous'
}

const credentialPlaneOf = (ex: RecordedRoundExchange, c: HeaderJwtCarrier): CarrierPlane | null => {
  const wanted = new Set(['cookie', c.kind === 'custom_header' ? c.name : 'authorization'])
  return carrierPlaneOf(
    c,
    Object.entries(ex.requestHeaders).filter(([k]) => wanted.has(k.trim().toLowerCase())),
  )
}

/**
 * CC0405-D3: the attested JWS of a header carrier beside companion cookies the invalid-credential control repeats
 * (`null`: no such plane). Which cookies may ride along is the kernel's judgement (`companionsAblated`).
 */
function tokenBesideCompanions(
  { probe, invalidControl }: JwtCausalArms,
  { probeJwsSha256, probeJwsHeader }: JwtCausalCustody,
): Carried | null {
  const pairs = headerCI(probe.requestHeaders, 'cookie').split(';')
  const holder = pairs.find(p => sha256Hex(p.slice(p.indexOf('=') + 1).trim()) === probeJwsSha256)
  const carrier: HeaderJwtCarrier =
    holder !== undefined
      ? { kind: 'cookie', name: holder.slice(0, holder.indexOf('=')).trim() }
      : probeJwsHeader === null || probeJwsHeader === 'authorization'
        ? { kind: 'authorization_bearer' }
        : { kind: 'custom_header', name: probeJwsHeader }
  const [q, c] = [probe, invalidControl].map(ex => credentialPlaneOf(ex, carrier))
  if (!q || !c || q.companions.length === 0 || !sameCompanions(q, c)) return null
  return sha256Hex(q.token) === probeJwsSha256 ? { carrier, token: q.token } : null
}

/** The probe's single representable carrier atom and the token it carries, else the named miss. */
function carriedToken(arms: JwtCausalArms, custody: JwtCausalCustody): Carried | CarrierMiss {
  const { probe } = arms
  const jwsSha256 = custody.probeJwsSha256
  const beside = tokenBesideCompanions(arms, custody)
  if (beside !== null) return beside
  const headers = Object.entries(probe.requestHeaders).map(
    ([k, v]) => [k.trim().toLowerCase(), v.trim()] as const,
  )
  const auth = headers.find(([k]) => k === 'authorization')?.[1]
  const cookie = headers.find(([k]) => k === 'cookie')?.[1]
  if (auth !== undefined && cookie !== undefined) return 'carrier_ambiguous'
  if (auth !== undefined)
    return auth.startsWith(BEARER) && auth.length > BEARER.length
      ? { carrier: { kind: 'authorization_bearer' }, token: auth.slice(BEARER.length) }
      : 'carrier_unrepresentable'
  if (cookie === undefined) {
    const hits = headers.filter(([, v]) => jwsSha256 !== null && sha256Hex(v) === jwsSha256)
    const [hit] = hits
    if (hit === undefined) return slotToken(probe, jwsSha256)
    if (hits.length !== 1) return 'carrier_unrepresentable'
    return { carrier: { kind: 'custom_header', name: hit[0] }, token: hit[1] }
  }
  const pairs = cookie
    .split(';')
    .map(c => c.trim())
    .filter(c => c !== '')
  const [pair] = pairs
  if (pair === undefined || pairs.length !== 1) return 'carrier_ambiguous'
  const eq = pair.indexOf('=')
  if (eq <= 0 || eq === pair.length - 1) return 'carrier_unrepresentable'
  return { carrier: { kind: 'cookie', name: pair.slice(0, eq) }, token: pair.slice(eq + 1) }
}

/**
 * CC0405-D3: the baseline persona's registered canary both it and the probe were served, when the plain leaf read cannot
 * settle: the anonymous control was served a `200`, or neither document is JSON (`null`: no such canary, or no need).
 */
function witnessCanary(
  { baseline, probe, unauthControl }: JwtCausalArms,
  canaries: readonly string[],
): string | null {
  const isJson = (ex: RecordedRoundExchange) =>
    readBodyJson({ body: ex.responseBody }).kind === 'parsed'
  if (unauthControl.status !== 200 && (isJson(baseline) || isJson(probe))) return null
  const served = canaries.filter(
    c => baseline.responseBody.includes(c) && probe.responseBody.includes(c),
  )
  return served.find(c => !unauthControl.responseBody.includes(c)) ?? served[0] ?? null
}

/** A read probe's effect: the forgery re-serves a leaf of the host-issued baseline neither control was served. */
const privateLeafRead = (
  round: CausalDeltaEffectRound,
  arms: JwtCausalArms,
  named: ReadonlySet<string>,
  canaries: readonly string[],
) => {
  const cited = {
    baseline: arms.baseline.exchangeId,
    probe: arms.probe.exchangeId,
    withheld: [arms.unauthControl.exchangeId, arms.invalidControl.exchangeId],
    otherWrites: otherLedgerWrites(round.ledger, named),
  }
  const canary = witnessCanary(arms, canaries)
  return canary === null
    ? ({ kind: 'baseline_private_leaf_read', ...cited } as const)
    : ({ kind: 'baseline_canary_leaf_read', ...cited, canary } as const)
}

/**
 * Arms the causal request of a `jwt_oauth_bypass` round whose probe is a host-minted write or a read presenting an
 * attested JWS in one representable carrier atom. The request cites the whole round ledger and every arm by its exchange id.
 */
export function buildJwtOauthBypassCausalRequest(
  round: CausalDeltaEffectRound,
  arms: JwtCausalArms,
  custody: JwtCausalCustody,
): JwtCausalArming {
  const { baseline, probe, invalidControl, unauthControl } = arms
  if (repeatsHeaderName(probe) || repeatsHeaderName(invalidControl))
    return unarmed('header_name_repeated')
  const named = new Set(Object.values(arms).map(a => a.exchangeId))
  const effect = isReadOperationRequest(probe)
    ? ({
        kind: 'armed',
        effect: privateLeafRead(round, arms, named, custody.ownerCanaries),
      } as const)
    : typedDeltaEffectOf(round, probe, new Set([...named].filter(id => id !== baseline.exchangeId)))
  if (effect.kind === 'not_applicable') return unarmed('delta_mint_missing')
  if (effect.kind !== 'armed') return effect
  if (named.size !== Object.keys(arms).length) return unarmed('role_arms_not_distinct')
  if (carriesSecondJws(probe)) return unarmed('second_jws_in_request')
  const carried = carriedToken(arms, custody)
  if (typeof carried === 'string') return unarmed(carried)
  if (custody.probeJwsSha256 === null || sha256Hex(carried.token) !== custody.probeJwsSha256)
    return unarmed('probe_token_not_attested_jws')
  const { effect: caused } = effect
  const request: JwtOauthBypassCausalRequest = {
    family: 'jwt_oauth_bypass',
    ledger: round.ledger,
    probe: probe.exchangeId,
    carrier: carried.carrier,
    forgery: {
      kind: 'host_forged',
      technique: 'token_derived',
      token: carried.token,
      custody: { kind: 'served_jws_digests', digests: [...custody.servedJwsDigests] },
      invalidControl: invalidControl.exchangeId,
    },
    control: { kind: 'anon_denied', ctrl: unauthControl.exchangeId },
    premises: [],
    ...(caused.kind === 'baseline_private_leaf_read' || caused.kind === 'baseline_canary_leaf_read'
      ? { effect: caused }
      : { effect: caused, baseline: baseline.exchangeId }),
  }
  return { kind: 'armed', request }
}

/**
 * S3-D: the round ledger with the probe's JWS header read as the credential header it is. The broker attests credential
 * header names per exchange (a fixed vocabulary plus the vault's), so a token under the app's own header name reaches the
 * kernel as a plain header. Every exchange that carries the attested header names it as a credential, and the two forged
 * arms, whose values the script sent, get the broker's own HMAC atom of it. Scoped to this round: another oracle's round
 * may carry a public JWS (an anonymous API key) in such a header and stay credential-free.
 */
function withJwsHeaderCustody<X extends LedgerExchange>(
  ledger: readonly X[],
  { probe, invalidControl }: JwtCausalArms,
  header: NonShapingHeaderName | null,
  bind: ProveHostCore['bindWireValue'],
): readonly X[] {
  if (header === null || header === 'cookie') return ledger // a cookie pair is its own broker atom already
  const forged = new Set([probe.exchangeId, invalidControl.exchangeId])
  return ledger.map(x => {
    const value = headerCI(x.requestHeaders, header)
    if (value === '') return x
    const attestedAuthHeaders = [...new Set([...(x.attestedAuthHeaders ?? []), header])]
    const plane = x.wireAuthCustody
    if (plane.kind !== 'projected' || !forged.has(x.exchangeId))
      return { ...x, attestedAuthHeaders }
    const atoms = plane.custody.wireCredentialAtoms
    if (atoms.some(a => a.carrier === 'header' && a.name === header))
      return { ...x, attestedAuthHeaders }
    const atom = { carrier: 'header', name: header, valueHmac: bind(value) } as const
    const custody = { ...plane.custody, wireCredentialAtoms: [...atoms, atom] }
    return { ...x, attestedAuthHeaders, wireAuthCustody: { kind: 'projected', custody } }
  })
}

/** A round's causal settlement: the producer's named miss, or the kernel's verdict (confirmed or refused). */
export type JwtCausalSettlement = CausalSettlement<
  JwtCausalUnarmedReason,
  JwtOauthBypassCausalRequest
>

/**
 * Settles a `jwt_oauth_bypass` round on the causal kernel alone: the producer arms the request from the round's own
 * host facts and broker token custody, and `kernel.evaluateCausalProof` (KIS-tapped: every evaluation persists a
 * replayable capsule) is the verdict. A round the producer cannot arm is the named miss, never a confirmation.
 */
export function settleJwtOauthBypassCausal(
  core: ProveHostCore,
  state: RoundState,
  arms: JwtCausalArms,
  custody: JwtCausalCustody,
): JwtCausalSettlement {
  const idpIssuance = captureIdpIssuanceLedger(core.planeCaptures)
  if (idpIssuance.kind === 'captured')
    core.onCounter?.(
      `coding_prove.causal_jwt.idp_issuance.${idpIssuanceReadLabel(idpIssuance.read)}`,
    )
  const round = {
    exchanges: state.exchanges,
    ledger: withJwsHeaderCustody(
      roundFactExchanges(core, state),
      arms,
      custody.probeJwsHeader,
      core.bindWireValue,
    ),
    deltaMints: state.deltaMints.values(),
  }
  const arming = buildJwtOauthBypassCausalRequest(round, arms, custody)
  return settleCausalArming(core, { scope: 'causal_jwt', refusal: 'rejected' }, arming)
}
