/**
 * An `attested` OOB round for tests of the seams that only relay it (escalation ladder, stored-sink re-trigger). Its
 * witness is a real minted kernel confirmation of an unrelated round (the host cannot mint one), so a relay test never
 * forges a verdict; the kernel's own `oob_custody` judgement is proven in the OOB custody loopback tests.
 */
import { settleAlgebraicEvalRound } from '../../src/server/kernel/index.ts'
import type { ProveOobRoundAttestation } from '../../src/server/verify/coding-prove/oob/custody-session.ts'
import { buildAlgebraicRound } from './algebraic-eval-round-kit.ts'

export function attestedOobRound(probeExchangeId: string): ProveOobRoundAttestation {
  const settled = settleAlgebraicEvalRound(buildAlgebraicRound().round)
  if (!settled.ok) throw new Error('attestedOobRound: the kit round no longer discharges')
  return {
    kind: 'attested',
    oobEventIds: ['e'],
    confirmation: {
      witness: settled.verdict,
      tier: 'response_secret_readback',
      probeExchangeId,
      judgedExchangeIds: new Set([probeExchangeId]),
    },
  }
}
