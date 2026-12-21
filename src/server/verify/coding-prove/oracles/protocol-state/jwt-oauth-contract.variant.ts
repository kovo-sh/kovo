/**
 * `protocol_state` variant `jwt_oauth_bypass` (`layer: verify`): the valid baseline, invalid control, tampered probe
 * and unauthenticated control arms, plus c55 M2 wire-token custody. The forged arms must be provably credential-free
 * apart from the token the script presented, and a probe replaying an in-run issued credential is genuine auth. Each
 * arm is its role's causal receipt (`causalRoleReceipts`): an ambiguous role binding is a named gap, never a guess. A
 * tag-free `kovo.diff` round reads its `observe` read as `baseline`; an unbound `unauthControl` is the host's.
 * P2-2B-2: the causal kernel is the round's ONLY verdict source: the producer (`prove-causal-jwt-producer.ts`) arms the
 * `JwtOauthBypassCausalRequest` from the round's own wire facts and `kernel.evaluateCausalProof` settles it; a round
 * the producer cannot arm is a named custody gap, never a confirmation.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { attestWireCustody } from '../../../../boundary/transport/broker-wire-custody.ts'
import {
  type JwtCausalCustody,
  type JwtForgeTechnique,
  settleJwtOauthBypassCausal,
} from '../../prove-causal-jwt-producer.ts'
import { causalRoleReceiptGap, causalRoleReceipts } from '../../prove-exchange-views.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import {
  armCustodyOf,
  contractOf,
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  ProtocolParamError,
  type ProtocolVariant,
  stringParam,
} from '../../prove-protocol-state-contracts.ts'
import {
  armJarCustodyOf,
  FORGED_ARM_CUSTODY_GAP,
  isCredentialFreeForgedArm,
  replaysRoundIssuedCredential,
} from '../../prove-protocol-wire-credentials.ts'
import { anonReplayOfRole } from '../../prove-protocol-state-diff-synthesis.ts'
import type { ResolvedProtocolCustodySubGap } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundState } from '../../prove-round-state.ts'

/**
 * c55 M2 wire-token custody of a `jwt_oauth_bypass` round: the broker wire-custody primitive (`attestWireCustody`)
 * over each recorded exchange. The probe's JWS is the single one its credential plane carried (broker-attested header
 * names plus every header the canonical predicate classified as script-presented); the served digests union every
 * response of the round (the seam's exact-scrubbed view keeps target-returned tokens readable).
 */
function jwtTokenCustodyOf(
  core: ProveHostCore,
  round: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): JwtCausalCustody {
  const attest = (ex: RecordedRoundExchange) => {
    const { fact, creds } = armCustodyOf(core, ex)
    const presentedNames = creds.presented.map(c => c.slice(0, c.indexOf(':')))
    return attestWireCustody(undefined, 'default', {
      outboundHeaders: ex.requestHeaders,
      attestedHeaderNames: [
        ...(fact?.wireCredentialProvenance?.headerNames ?? []),
        ...presentedNames,
      ],
      rawResponseHeaders: ex.responseHeaders as IncomingHttpHeaders,
      rawBody: ex.responseBody,
    })
  }
  return {
    probeJwsSha256: attest(probe).wireJwt?.jwsSha256 ?? null,
    servedJwsDigests: [...new Set(round.flatMap(ex => attest(ex).servedJwsDigests))].sort(),
  }
}

/** Every host-forged technique the causal adapter judges (`tamperKind` param). */
const TECHNIQUES = [
  'alg_none',
  'alg_confusion',
  'signature_stripped',
  'unverified_signature',
  'cross_issuer',
  'tampered_claim',
] as const satisfies readonly JwtForgeTechnique[]

/** The `tamperKind` param as a causal forge technique (absent / unknown: a `ProtocolParamError`, fail closed). */
function techniqueOf(state: RoundState): JwtForgeTechnique {
  const raw = stringParam(state, 'tamperKind')
  const hit = TECHNIQUES.find(t => t === raw)
  if (hit !== undefined) return hit
  const subGap = {
    gap: raw === '' ? 'param_missing' : 'param_malformed',
    name: 'tamperKind',
  } as const
  throw new ProtocolParamError(
    subGap,
    `tamperKind ${JSON.stringify(raw)}: expected one of [${TECHNIQUES.join(', ')}]`,
  )
}

const ROLES = ['baseline', 'control', 'unauthControl', 'probe'] as const
const rolesOf = (state: RoundState) =>
  causalRoleReceipts(state.exchanges, [contractOf('jwt_oauth_bypass')], ROLES)

const forgedGap = (subGap: ResolvedProtocolCustodySubGap) => ({
  reasonCode: 'missing_protocol_state_custody',
  gap: FORGED_ARM_CUSTODY_GAP,
  subGap,
})

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const roles = rolesOf(state)
    if (roles.kind === 'refused') return causalRoleReceiptGap(roles)
    const [baseline, control, unauthControl, probe] = ROLES.map(r => roles.receiptOf(r))
    if (!baseline || !control || !unauthControl || !probe) return null
    // The forged arms must be provably credential-free apart from the token the script presented.
    const roundFacts = state.exchanges.map(ex => ({
      seq: ex.seq,
      fact: armCustodyOf(core, ex).fact,
    }))
    const forgedUnproven = [control, probe].find(ex => {
      const { principal, creds, fact } = armCustodyOf(core, ex)
      const jar = armJarCustodyOf({ ...ex, fact }, roundFacts)
      return !isCredentialFreeForgedArm(principal, creds, jar)
    })
    if (forgedUnproven)
      return forgedGap({ gap: 'credential_unbound', persona: forgedUnproven.actorPersona })
    const tamperKind = techniqueOf(state)
    const custody = jwtTokenCustodyOf(core, state.exchanges, probe)
    // BH109: a probe replaying an in-run issued credential is genuine auth, whether it rides a header, the query or
    // the body. The causal kernel already refuses a target-served probe JWS (`probe_token_target_served`, named
    // precisely); the host gap covers every other carrier.
    const servedJws =
      custody.probeJwsSha256 !== null && custody.servedJwsDigests.includes(custody.probeJwsSha256)
    if (
      !servedJws &&
      replaysRoundIssuedCredential(state.exchanges, probe, armCustodyOf(core, probe).creds)
    )
      return forgedGap({ gap: 'token_custody', tamperKind })
    const arms = { baseline, invalidControl: control, unauthControl, probe }
    const settled = settleJwtOauthBypassCausal(core, state, arms, custody, tamperKind)
    if (settled.kind === 'unarmed') {
      const gap = `the causal jwt_oauth_bypass request is unarmed (${settled.reason})`
      return { gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
    }
    const cited = [baseline, control, unauthControl, probe]
    return { causal: settled.result, cited, vulnClass: 'jwt' }
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
  // Hook 2: an unbound `unauthControl` is the host's isolated anonymous replay of the tampered probe (its forged
  // credential stripped), sent after every script hop.
  diffHooks: {
    afterControl: NO_DIFF_HOOKS.afterControl,
    beforeSettle: anonReplayOfRole(() => contractOf('jwt_oauth_bypass'), 'probe'),
  },
}
