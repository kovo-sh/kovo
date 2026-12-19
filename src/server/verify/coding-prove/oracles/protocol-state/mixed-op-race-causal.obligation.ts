/**
 * PGT-E5 causal obligation of a confirmed `mixed_op_race` round (`layer: verify`): a legacy race confirmation whose
 * host facts arm the causal producer and whose `single_winner` request `kernel.evaluateCausalProof` refuses is vetoed
 * with the kernel's verbatim causal miss (`prove-causal-veto.ts`); a round the producer cannot arm (or the kernel
 * confirms) keeps the legacy verdict. The obligation only ever rejects a confirmation, never upgrades a rejection.
 */
import { mixedOpRaceCausalVeto } from '../../prove-causal-veto.ts'
import type { ProtocolVariant } from '../../prove-protocol-state-contracts.ts'

export const mixedOpRaceCausalObligation: ProtocolVariant['vetoConfirmed'] = (
  core,
  state,
  resolvedPath,
) => mixedOpRaceCausalVeto(core, state, resolvedPath)
