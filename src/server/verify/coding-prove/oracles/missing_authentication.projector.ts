/**
 * DJBLH W1-A1 `missing_authentication` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * credential-free served write is cited by id; the anon-read-denied control and the mutation are sealed custody. The
 * request's `ledger` is the round's host facts in host order; every nested citation, premise and sealed effect is
 * host custody. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing causal KIS codec.
 * Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>

export const projector = defineIdSlotProjector<
  'missing_authentication',
  Input,
  RawFactExchangeInput,
  'probe',
  'ledger'
>({
  family: 'missing_authentication',
  ids: { probe: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe' },
  settle: settleCausalProofKis,
})
