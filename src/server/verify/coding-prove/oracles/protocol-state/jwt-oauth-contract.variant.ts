/**
 * `protocol_state` variant `jwt_oauth_bypass` (`layer: verify`): the valid baseline, invalid control, tampered probe
 * and unauthenticated control arms, plus c55 M2 wire-token custody. The forged arms must be provably credential-free
 * apart from the token the script presented, and a probe replaying an in-run issued credential is genuine auth. Each
 * arm is its role's causal receipt (`causalRoleReceipts`): an ambiguous role binding is a named gap, never a guess. A
 * tag-free `kovo.diff` round reads its `observe` read as `baseline`; an unbound `unauthControl` is the host's.
 * P2-2B-Pre-2h: a kernel confirmation must still meet the causal `jwt_oauth_bypass` obligation: a round whose host
 * facts arm the causal producer (`prove-causal-jwt-producer.ts`) and whose request the kernel refuses is vetoed.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { attestWireCustody } from '../../../../boundary/transport/broker-wire-custody.ts'
import type { JwtTamperKind, JwtTokenCustody } from '../../../../kernel/oracles/protocol-state.ts'
import { jwtTokenCustodyGap } from '../../../../kernel/oracles/protocol-state-jwt.ts'
import { jwtOauthBypassCausalVeto } from '../../prove-causal-jwt-producer.ts'
import { causalRoleReceiptGap, causalRoleReceipts } from '../../prove-exchange-views.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import {
  armCustodyOf,
  contractOf,
  NO_DIFF_HOOKS,
  protocolArmOf,
  protocolCustodyRequest,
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
 * over each recorded exchange. An arm's JWS is the single one its credential plane carried (broker-attested header
 * names plus every header the canonical predicate classified as script-presented); the served digests union every
 * response of the round (the seam's exact-scrubbed view keeps target-returned tokens readable).
 */
function jwtTokenCustodyOf(
  core: ProveHostCore,
  round: readonly RecordedRoundExchange[],
  arms: Readonly<Record<'baseline' | 'control' | 'probe', RecordedRoundExchange | undefined>>,
): JwtTokenCustody {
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
  const token = (ex: RecordedRoundExchange | undefined) => (ex && attest(ex).wireJwt) || null
  return {
    baseline: token(arms.baseline),
    control: token(arms.control),
    probe: token(arms.probe),
    servedJwsDigests: [...new Set(round.flatMap(ex => attest(ex).servedJwsDigests))].sort(),
  }
}

const ROLES = ['baseline', 'control', 'unauthControl', 'probe'] as const
const rolesOf = (state: RoundState) =>
  causalRoleReceipts(state.exchanges, [contractOf('jwt_oauth_bypass')], ROLES)

/**
 * The causal obligation of a kernel-confirmed round: every role arm bound, the producer arms the causal request from
 * the round's own wire facts and broker token custody; a kernel causal miss vetoes, anything else keeps the verdict.
 */
const vetoConfirmed: ProtocolVariant['vetoConfirmed'] = (core, state, resolvedPath) => {
  const roles = rolesOf(state)
  if (roles.kind === 'refused') return null
  const [baseline, invalidControl, unauthControl, probe] = ROLES.map(r => roles.receiptOf(r))
  if (!baseline || !invalidControl || !unauthControl || !probe) return null
  const tamperKind = stringParam(state, 'tamperKind') as JwtTamperKind
  const custody = jwtTokenCustodyOf(core, state.exchanges, {
    baseline,
    control: invalidControl,
    probe,
  })
  const arms = { baseline, invalidControl, unauthControl, probe }
  const bound = {
    probeJwsSha256: custody.probe?.jwsSha256 ?? null,
    servedJwsDigests: custody.servedJwsDigests,
  }
  return jwtOauthBypassCausalVeto(core, state, arms, bound, tamperKind, resolvedPath)
}

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const roles = rolesOf(state)
    if (roles.kind === 'refused') return causalRoleReceiptGap(roles)
    const first = roles.receiptOf
    const arm = (ex: RecordedRoundExchange | undefined) =>
      ex ? protocolArmOf(core, state, ex) : null
    const [baseline, control, probe] = [first('baseline'), first('control'), first('probe')]
    const unauth = first('unauthControl')
    // The forged arms must be provably credential-free apart from the token the script presented.
    const roundFacts = state.exchanges.map(ex => ({
      seq: ex.seq,
      fact: armCustodyOf(core, ex).fact,
    }))
    const forgedUnproven = [control, probe].find(ex => {
      if (!ex) return false
      const { principal, creds, fact } = armCustodyOf(core, ex)
      const jar = armJarCustodyOf({ ...ex, fact }, roundFacts)
      return !isCredentialFreeForgedArm(principal, creds, jar)
    })
    const forgedGap = (subGap: ResolvedProtocolCustodySubGap) => ({
      reasonCode: 'missing_protocol_state_custody',
      gap: FORGED_ARM_CUSTODY_GAP,
      subGap,
    })
    if (forgedUnproven)
      return forgedGap({ gap: 'credential_unbound', persona: forgedUnproven.actorPersona })
    const tamperKind = stringParam(state, 'tamperKind') as JwtTamperKind
    const tokenCustody = jwtTokenCustodyOf(core, state.exchanges, { baseline, control, probe })
    // BH109: a probe replaying an in-run issued credential is genuine auth, whether it rides a header, the query or
    // the body. The kernel's attested JWS plane already vetoes a target-served probe JWS (never confirms, names it
    // precisely); the host gap covers every other carrier.
    const issued =
      probe && replaysRoundIssuedCredential(state.exchanges, probe, armCustodyOf(core, probe).creds)
    if (issued && jwtTokenCustodyGap(tamperKind, tokenCustody)?.[0] !== 'credential_custody')
      return forgedGap({ gap: 'token_custody', tamperKind })
    const request = protocolCustodyRequest({
      oracle: 'jwt_oauth_bypass',
      input: {
        tamperKind,
        validBaseline: arm(baseline),
        invalidControl: arm(control),
        tamperedProbe: arm(probe),
        unauthControl: arm(unauth),
        tokenCustody,
      },
    })
    return { request, cited: [baseline, control, unauth, probe], vulnClass: 'jwt' }
  },
  vetoConfirmed,
  // Hook 2: an unbound `unauthControl` is the host's isolated anonymous replay of the tampered probe (its forged
  // credential stripped), sent after every script hop.
  diffHooks: {
    afterControl: NO_DIFF_HOOKS.afterControl,
    beforeSettle: anonReplayOfRole(() => contractOf('jwt_oauth_bypass'), 'probe'),
  },
}
