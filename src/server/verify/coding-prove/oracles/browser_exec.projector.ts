/**
 * DJBLH W1-A1 `browser_exec` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): every delivery
 * (`stored_write`, `direct_navigation`, `authorized_stored_write`) cites its arms inside the delivery-specific
 * sealed fields. The request's `ledger` is the round's host facts in host order; every nested citation, premise and
 * sealed effect is host custody. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing
 * causal KIS codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'browser_exec' }>

export const projector = defineIdSlotProjector<
  'browser_exec',
  Input,
  RawFactExchangeInput,
  never,
  'ledger'
>({
  family: 'browser_exec',
  ids: {},
  transcript: 'ledger',
  sdkAliases: {},
  settle: settleCausalProofKis,
})
