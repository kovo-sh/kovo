/**
 * P2-2B-Pre-2h: the causal `jwt_oauth_bypass` host producer (`layer: verify`). The host assembles the id-addressed
 * `JwtOauthBypassCausalRequest` from the round's role-tagged arms and its own wire facts; the kernel's
 * `evaluateCausalProof` (`settleCausalProofRequest` -> `adaptJwtOauthBypass` over the causal evaluator) settles it:
 *  - the forgery: the declared tamper kind as the host-forged technique, the exact token the probe's single
 *    representable carrier atom (`Authorization: Bearer` or one cookie pair) put on the wire, bound to the broker's
 *    attested probe JWS by its SHA-256, plus the round's target-served JWS digests (`served_jws_digests` custody);
 *  - the invalid-credential control: the round's garbage-token `control` arm (the kernel binds it to the probe);
 *  - the `anon_denied` negative control: the round's credential-free `unauthControl` arm;
 *  - the probe's bounded effect: a write carrying exactly one host delta mint (`typedDeltaEffectOf`); a read probe has
 *    no bounded effect, so no request is armed;
 *  - header repetition seals: a case-folded repeated request header on the probe or the control is ambiguous (a
 *    first-wins server may read the other copy), so no carrier is derived from it.
 * Every producer miss is an explicit `unarmed` reason; only the kernel settles a verdict, and only its miss vetoes.
 */
import { createHash } from 'node:crypto'
import type { JwtOauthBypassCausalRequest } from '../../kernel/index.ts'
import { evaluateCausalProofWithKis } from './prove-causal-authz-settlement.ts'
import {
  type CausalDeltaEffectRound,
  typedDeltaEffectOf,
} from './prove-causal-temporal-producer.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'

/**
 * The round's cited `jwt_oauth_bypass` arms (each a distinct recorded exchange of the round). The legacy `baseline`
 * role is deliberately absent: the causal request never cites it, so a served baseline write stays in `otherWrites`
 * (the kernel's quiet window), never hidden as a named arm.
 */
export interface JwtCausalArms {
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

/** The causal arming of one round: no bounded effect, a named producer miss, or the kernel request. */
export type JwtCausalArming =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly request: JwtOauthBypassCausalRequest }

/** The causal adapter's host-forged technique (every legacy `JwtTamperKind` is one). */
type JwtForgeTechnique = Extract<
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
function carriedToken(probe: RecordedRoundExchange): Carried | string {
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
  if (cookie === undefined) return 'carrier_unrepresentable'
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
 * Arms the causal request of a `jwt_oauth_bypass` round whose probe is a host-minted write presenting an attested JWS
 * in one representable carrier atom. The request cites the whole round ledger and every arm by its exchange id.
 */
export function buildJwtOauthBypassCausalRequest(
  round: CausalDeltaEffectRound,
  arms: JwtCausalArms,
  custody: JwtCausalCustody,
  tamperKind: JwtForgeTechnique,
): JwtCausalArming {
  const { probe, invalidControl, unauthControl } = arms
  if (repeatsHeaderName(probe) || repeatsHeaderName(invalidControl))
    return unarmed('header_name_repeated')
  const named = new Set(Object.values(arms).map(a => a.exchangeId))
  const effect = typedDeltaEffectOf(round, probe, named)
  if (effect.kind !== 'armed') return effect
  if (named.size !== Object.keys(arms).length) return unarmed('role_arms_not_distinct')
  const carried = carriedToken(probe)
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

/**
 * The causal veto of a legacy-confirmed `jwt_oauth_bypass` round: a round whose host facts arm the producer and whose
 * request `kernel.evaluateCausalProof` (KIS-tapped) refuses is rejected with the kernel's verbatim causal miss; a round
 * the producer cannot arm (or that the kernel confirms) keeps the legacy verdict (`null`).
 */
export function jwtOauthBypassCausalVeto(
  core: ProveHostCore,
  state: RoundState,
  arms: JwtCausalArms,
  custody: JwtCausalCustody,
  tamperKind: JwtForgeTechnique,
  pathTemplate: string | undefined,
): RoundExecutionResult | null {
  const round = {
    exchanges: state.exchanges,
    ledger: roundFactExchanges(core, state),
    deltaMints: state.deltaMints.values(),
  }
  const arming = buildJwtOauthBypassCausalRequest(round, arms, custody, tamperKind)
  switch (arming.kind) {
    case 'not_applicable':
      return null
    case 'unarmed':
      core.onCounter?.(`coding_prove.causal_jwt.unarmed.${arming.reason}`)
      return null
    case 'armed':
      break
    default: {
      const unreachable: never = arming
      throw new TypeError(`unknown jwt causal arming ${JSON.stringify(unreachable)}`)
    }
  }
  const verdict = evaluateCausalProofWithKis(core, arming.request)
  if (verdict.ok) {
    core.onCounter?.('coding_prove.causal_jwt.confirmed')
    return null
  }
  core.onCounter?.(`coding_prove.causal_jwt.vetoed.${verdict.rejectCode}`)
  return causalMissRejection(pathTemplate, verdict, 'protocol_state')
}
