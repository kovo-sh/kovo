/**
 * DJBLH W1-A1 `oob_custody` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the OOB custody
 * request cites its probe by id; the trigger window, callback and control twin are sealed custody. The request's
 * `ledger` is the round's host facts in host order; every nested citation, premise and sealed effect is host
 * custody. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data
 * only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'oob_custody' }>

export const projector = defineIdSlotProjector<
  'oob_custody',
  Input,
  RawFactExchangeInput,
  'probe',
  'ledger'
>({
  family: 'oob_custody',
  ids: { probe: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe' },
  settle: settleCausalProofKis,
})
