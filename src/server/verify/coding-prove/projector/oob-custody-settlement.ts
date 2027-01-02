/**
 * The `oob_custody` settlement (`layer: verify`, synchronous, zero sends): the round's prepared OOB attestation ->
 * its one verdict. The causal kernel already judged the round while the host drained its broker
 * (`oob/custody-session.ts` -> `settleRoundOobCausal` -> `evaluateCausalProof`, whose `oob_callback` leaf derives the
 * boundary tier through `deriveOobBoundaryTier`), so a confirmation relays that kernel witness as is and everything else
 * fails closed on its own code. No receipt rule re-judges an OOB round, and the script's return value is never consulted.
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../run-status.ts'
import { withCausalUnsat } from '../causal/producer-kit.ts'
import { OOB_MINT_USAGE } from '../oob/carrier-mint.ts'
import { type OobCustodyAttestation, oobRoundDrainReject } from '../oob/custody-session.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { withSettledProbe } from '../prove-receipt-probe.ts'
import type { ProofRoundEnvelope } from '../prove-round-envelope.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../prove-round-state.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'
import { confirmedSettlement, machineCode } from '../settlement-result.ts'

const REJECTED = 'oob_custody_rejected'
const FAILED_STAGE = 'oob_custody'

/**
 * A rejected OOB custody attestation as the round's settlement. A kernel causal miss relays its typed UNSAT (an
 * obligation diff with its arm citations, or a primitive miss) verbatim onto the rejection, so it reaches the
 * structured rejection facts (`witness.kind: 'obligation' | 'primitive'`) instead of surviving only as hint prose; a
 * host gate, an unarmed round or a family gate miss carries neither.
 */
export function oobCustodyRejection(
  pathTemplate: string | undefined,
  oob: Extract<OobCustodyAttestation, { readonly kind: 'rejected' }>,
): RoundExecutionResult {
  const reasonCode = machineCode(REJECTED, oob.reasonCode)
  const rejection = rejectedSettlement(pathTemplate, reasonCode, oob.hint, FAILED_STAGE)
  const w = oob.witness
  return w.kind === 'settled' && !w.result.ok
    ? withCausalUnsat(rejection, w.result.unsat)
    : rejection
}

/** The causal kernel's OOB confirmation as the round's settlement, citing the exchanges and broker events it rests on. */
function oobConfirmation(
  pathTemplate: string | undefined,
  oracle: string,
  round: Pick<ProofRoundEnvelope, 'exchanges'>,
  { confirmation, oobEventIds }: Extract<OobCustodyAttestation, { readonly kind: 'attested' }>,
): RoundExecutionResult {
  const { witness, judgedExchangeIds, probeExchangeId } = confirmation
  const exchangeIds = round.exchanges.map(e => e.exchangeId).filter(id => judgedExchangeIds.has(id))
  const receipt = { oracle, exchangeIds, oobEventIds: [...oobEventIds] }
  return withSettledProbe(
    confirmedSettlement(witness, pathTemplate, 'confirmed', receipt),
    probeExchangeId,
  )
}

/** Settle one sealed OOB round on the causal kernel's verdict, relayed as is. */
export function settleOobCustodyRound(
  core: Pick<ProveHostCore, 'onCounter'>,
  round: Pick<ProofRoundEnvelope, 'exchanges' | 'probeAdjudication'>,
  input: ProofScriptInput,
  oob: OobCustodyAttestation,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, round)
  switch (oob.kind) {
    case 'attested':
      core.onCounter?.('coding_prove.oob.causal_direct_settled')
      return oobConfirmation(pathTemplate, input.oracle, round, oob)
    case 'rejected':
      return oobCustodyRejection(pathTemplate, oob)
    case 'drain_rejected': {
      const [code, hint] = oobRoundDrainReject(oob.witness)
      const reasonCode = machineCode(REJECTED, code)
      return rejectedSettlement(pathTemplate, reasonCode, `${hint} ${OOB_MINT_USAGE}`, FAILED_STAGE)
    }
    default:
      return assertNever(oob, 'OobCustodyAttestation')
  }
}
