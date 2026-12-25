/**
 * P2-2B-Pre-2h: the causal `jwt_oauth_bypass` host producer (`layer: verify`). The host assembles the id-addressed
 * `JwtOauthBypassCausalRequest` from the round's role-tagged arms and its own wire facts; the kernel's
 * `evaluateCausalProof` (`settleCausalProofRequest` -> `adaptJwtOauthBypass` over the causal evaluator) settles it
 * (P2-2B-2: the ONLY verdict source of a `jwt_oauth_bypass` round; no legacy sub-oracle remains):
 *  - the forgery: the declared tamper kind as the host-forged technique, the exact token the probe's single
 *    representable carrier atom (`Authorization: Bearer`, one cookie pair, or 2B-Pre-2k2 the one custom header whose
 *    whole value is the attested JWS) put on the wire, bound to the broker's attested probe JWS by its SHA-256, plus
 *    the round's target-served JWS digests (`served_jws_digests` custody);
 *  - the invalid-credential control: the round's garbage-token `control` arm (the kernel binds it to the probe);
 *  - the `anon_denied` negative control: the round's credential-free `unauthControl` arm;
 *  - the probe's bounded effect: a write carrying exactly one host delta mint (`typedDeltaEffectOf`; a write without
 *    one is the named miss `delta_mint_missing`), or (2B-Pre-2k2) a read probe's `baseline_private_leaf_read` of the
 *    `baseline` arm, withheld from both denied controls. The shared protocol decoder, never the HTTP method, classes the
 *    probe (a `POST /graphql` query is a read), exactly as the kernel's `privateLeafStage` re-checks it;
 *  - header repetition seals: a case-folded repeated request header on the probe or the control is ambiguous (a
 *    first-wins server may read the other copy), so no carrier is derived from it.
 * Every producer miss is an explicit `unarmed` reason (the round is refused, never confirmed); only the kernel settles.
 * OPUS56 E1a: every settlement captures the run's host-signed mock IdP issuance ledger (`core.planeCaptures`
 * `oidc` plane) and counts a captured read as `coding_prove.causal_jwt.idp_issuance.<label>`; a run with no
 * ext host emits no counter (unchanged). The capture is not yet a kernel input.
 */
import { createHash } from 'node:crypto'
import type { CausalProofFacadeResult, JwtOauthBypassCausalRequest } from '../../kernel/index.ts'
import {
  captureIdpIssuanceLedger,
  idpIssuanceReadLabel,
} from '../../runtime/lab/ext-oidc-issuance-ledger.ts'
import { evaluateCausalProofWithKis, otherLedgerWrites } from './prove-causal-authz-settlement.ts'
import {
  type CausalDeltaEffectRound,
  typedDeltaEffectOf,
} from './prove-causal-temporal-producer.ts'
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
  readonly servedJwsDigests: readonly string[]
}

/** The causal arming of one round: a named producer miss, or the kernel request. */
export type JwtCausalArming =
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly request: JwtOauthBypassCausalRequest }

/** The causal adapter's host-forged technique (every legacy `JwtTamperKind` is one). */
export type JwtForgeTechnique = Extract<
  JwtOauthBypassCausalRequest['forgery'],
  { readonly kind: 'host_forged' }
>['technique']

type Carried = Pick<JwtOauthBypassCausalRequest, 'carrier'> & { readonly token: string }

const unarmed = (reason: string): JwtCausalArming => ({ kind: 'unarmed', reason })
const sha256Hex = (s: string): string => createHash('sha256').update(s).digest('hex')
const BEARER = 'Bearer '

const repeatsHeaderName = (ex: RecordedRoundExchange): boolean => {
  const names = Object.keys(ex.requestHeaders).map(k => k.trim().toLowerCase())
  return new Set(names).size !== names.length
}

/** The probe's single representable carrier atom and the token it carries, else the named miss. */
function carriedToken(probe: RecordedRoundExchange, jwsSha256: string | null): Carried | string {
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
    if (hit === undefined || hits.length !== 1) return 'carrier_unrepresentable'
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

/** A read probe's effect: the forgery re-serves a leaf of the host-issued baseline neither denied control was served. */
const privateLeafRead = (
  round: CausalDeltaEffectRound,
  { baseline, probe, invalidControl, unauthControl }: JwtCausalArms,
  named: ReadonlySet<string>,
): JwtOauthBypassCausalRequest['effect'] => ({
  kind: 'baseline_private_leaf_read',
  baseline: baseline.exchangeId,
  probe: probe.exchangeId,
  withheld: [unauthControl.exchangeId, invalidControl.exchangeId],
  otherWrites: otherLedgerWrites(round.ledger, named),
})

/**
 * Arms the causal request of a `jwt_oauth_bypass` round whose probe is a host-minted write or a read presenting an
 * attested JWS in one representable carrier atom. The request cites the whole round ledger and every arm by its exchange id.
 */
export function buildJwtOauthBypassCausalRequest(
  round: CausalDeltaEffectRound,
  arms: JwtCausalArms,
  custody: JwtCausalCustody,
  tamperKind: JwtForgeTechnique,
): JwtCausalArming {
  const { baseline, probe, invalidControl, unauthControl } = arms
  if (repeatsHeaderName(probe) || repeatsHeaderName(invalidControl))
    return unarmed('header_name_repeated')
  const named = new Set(Object.values(arms).map(a => a.exchangeId))
  const effect = isReadOperationRequest(probe)
    ? ({ kind: 'armed', effect: privateLeafRead(round, arms, named) } as const)
    : typedDeltaEffectOf(round, probe, new Set([...named].filter(id => id !== baseline.exchangeId)))
  if (effect.kind === 'not_applicable') return unarmed('delta_mint_missing')
  if (effect.kind !== 'armed') return effect
  if (named.size !== Object.keys(arms).length) return unarmed('role_arms_not_distinct')
  const carried = carriedToken(probe, custody.probeJwsSha256)
  if (typeof carried === 'string') return unarmed(carried)
  if (custody.probeJwsSha256 === null || sha256Hex(carried.token) !== custody.probeJwsSha256)
    return unarmed('probe_token_not_attested_jws')
  const request: JwtOauthBypassCausalRequest = {
    family: 'jwt_oauth_bypass',
    ledger: round.ledger,
    probe: probe.exchangeId,
    carrier: carried.carrier,
    forgery: {
      kind: 'host_forged',
      technique: tamperKind,
      token: carried.token,
      custody: { kind: 'served_jws_digests', digests: [...custody.servedJwsDigests] },
      invalidControl: invalidControl.exchangeId,
    },
    control: { kind: 'anon_denied', ctrl: unauthControl.exchangeId },
    effect: effect.effect,
    premises: [],
  }
  return { kind: 'armed', request }
}

/** A round's causal settlement: the producer's named miss, or the kernel's verdict (confirmed or refused). */
export type JwtCausalSettlement =
  | Extract<JwtCausalArming, { readonly kind: 'unarmed' }>
  | { readonly kind: 'settled'; readonly result: CausalProofFacadeResult }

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
  tamperKind: JwtForgeTechnique,
): JwtCausalSettlement {
  const idpIssuance = captureIdpIssuanceLedger(core.planeCaptures)
  if (idpIssuance.kind === 'captured')
    core.onCounter?.(
      `coding_prove.causal_jwt.idp_issuance.${idpIssuanceReadLabel(idpIssuance.read)}`,
    )
  const round = {
    exchanges: state.exchanges,
    ledger: roundFactExchanges(core, state),
    deltaMints: state.deltaMints.values(),
  }
  const arming = buildJwtOauthBypassCausalRequest(round, arms, custody, tamperKind)
  if (arming.kind === 'unarmed') {
    core.onCounter?.(`coding_prove.causal_jwt.unarmed.${arming.reason}`)
    return arming
  }
  const result = evaluateCausalProofWithKis(core, arming.request)
  core.onCounter?.(
    result.ok
      ? 'coding_prove.causal_jwt.confirmed'
      : `coding_prove.causal_jwt.rejected.${result.rejectCode}`,
  )
  return { kind: 'settled', result }
}
