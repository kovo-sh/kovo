/**
 * DJBLH W1-A1 `mixed_op_race` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the mixed-op
 * race request cites its racers by id, in the worker-declared arm order. The request's `ledger` is the round's host
 * facts in host order; every nested citation, premise and sealed effect is host custody. Settled by the untouched
 * `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'mixed_op_race' }>

export const projector = defineIdSlotProjector<
  'mixed_op_race',
  Input,
  RawFactExchangeInput,
  'racers',
  'ledger'
>({
  family: 'mixed_op_race',
  ids: { racers: { kind: 'many' } },
  transcript: 'ledger',
  sdkAliases: { probe: 'racers' },
  settle: settleCausalProofKis,
})
