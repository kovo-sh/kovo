/**
 * The token a probe's own answer issued, sealed in the custody of every capsule of its round (`layer: verify`): the review
 * credits what that token opened to the probe, whichever capsule holds the round.
 */
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { OracleExchange } from '../replay/kernel-input-snapshot.ts'
import { jarAccountPersonaOf } from './persona-aliases.ts'
import type { RoundCapsuleCustody } from './projector/round-capsule-custody.ts'
import { roundAuthJarIdOf, roundJarBearerMintOf } from './prove-auth-jar-transition.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { probeHeaderMintOf, type ProbeMint } from './prove-probe-header-mint.ts'
import type { RoundState } from './prove-round-state.ts'

/**
 * The token the probe's own `kovo.jar({ bearer })` was served, when the jar still holds it and no other exchange of the run
 * shows it; or, for a probe on no such jar, the one a later request sent in a credential header (`prove-probe-header-mint.ts`).
 */
function probeMintOf(core: ProveHostCore, state: RoundState, probeId: string): ProbeMint | null {
  const factLog = evidenceFactLog(core.evidence)
  if (factLog === undefined) return null
  const mint = roundJarBearerMintOf(state, probeId, factLog.orderedExchanges())
  const jarId = roundAuthJarIdOf(state, probeId)
  if (mint === null || jarId === null) return probeHeaderMintOf(state, probeId, factLog)
  if (!mint.freshAcrossRun) return null
  const riderPersona = jarAccountPersonaOf(`${state.session}:auth-jar:${jarId}`)
  return { tokenHmac: mint.valueHmac, riderPersona }
}

/**
 * `custody` beside the token the probe's own answer issued ({@link probeMintOf}). The jar keeps every settled mint by its
 * exchange; its adoption lock is never touched. Only the probe's own mint is named: no request can ride a token before its
 * answer, so it never reads as the probe's credential.
 */
export function withProbeMint(
  core: ProveHostCore,
  state: RoundState,
  custody: RoundCapsuleCustody,
  probe: Pick<OracleExchange, 'exchangeId' | 'actorPersona'>,
): RoundCapsuleCustody {
  const mint = probeMintOf(core, state, probe.exchangeId)
  if (mint === null) return custody
  core.onCounter?.('coding_prove.host_gap.probe_mint_sealed')
  return {
    ...custody,
    mintedBearers: new Map([
      ...custody.mintedBearers,
      [
        mint.riderPersona,
        {
          kind: 'minted_bearer',
          mintExchangeId: probe.exchangeId,
          mintActorPersona: isUnauthenticatedPersonaId(probe.actorPersona)
            ? null
            : probe.actorPersona,
          tokenHmac: mint.tokenHmac,
          sanitizedJwtClaims: null,
        },
      ],
    ]),
  }
}
