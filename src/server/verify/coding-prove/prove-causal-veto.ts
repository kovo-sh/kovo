/**
 * PGT-E5: shared relay of a `kernel.evaluateCausalProof` miss onto a prove settlement rejection (`layer: verify`), plus
 * the `mixed_op_race` causal veto. A causal miss is relayed verbatim (its typed UNSAT and next move); the host never
 * decides a verdict and a causal confirmation never replaces the legacy kernel's own confirmation.
 */
import type { CausalProofFacadeResult } from '../../kernel/index.ts'
import { nextMoveClause, withCausalUnsat } from './prove-causal-miss-relay.ts'
import { settleMixedOpRaceCausal } from './prove-causal-race-producer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { singleWinnerRound } from './prove-protocol-race-settlement.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'

/** A causal evaluation the kernel refused. */
export type CausalProofMiss = Extract<CausalProofFacadeResult, { readonly ok: false }>

/** The kernel's causal refusal as a settlement rejection: its reject code, UNSAT locus, worker move and typed UNSAT. */
export function causalMissRejection(
  pathTemplate: string | undefined,
  miss: CausalProofMiss,
  failedStage: string = miss.rejectCode,
): ReturnType<typeof withCausalUnsat<string>> {
  const u = miss.unsat
  const locus = 'cause' in u ? `obligation:${u.code}` : `${u.kind}:${u.reason}`
  const hint = `causal ${miss.rejectCode} (${locus})${nextMoveClause([u.nextMove])}`
  return withCausalUnsat(rejectedSettlement(pathTemplate, miss.rejectCode, hint, failedStage), u)
}

/**
 * The causal `single_winner` veto of a legacy-confirmed `mixed_op_race` round: a single-winner round
 * (`singleWinnerRound`) whose host facts arm the causal producer (`prove-causal-race-producer.ts`) and whose request the
 * kernel refuses is rejected. A round declaring another invariant (`count_exceeds_serial` above one), one the producer
 * cannot arm (e.g. no `beforeRead`) or one the kernel confirms keeps the legacy verdict (`null`).
 */
export function mixedOpRaceCausalVeto(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
): RoundExecutionResult | null {
  if (!singleWinnerRound(state)) return null
  const settled = settleMixedOpRaceCausal(core, state)
  if (settled.kind !== 'settled' || settled.result.ok) return null
  return causalMissRejection(pathTemplate, settled.result, 'protocol_state')
}
