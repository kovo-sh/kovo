/**
 * DJBLH W1-A1 `sensitive_disclosure` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * sensitive-disclosure request cites its boundary and disclosure arms inside sealed citations (no top-level arm id).
 * The request's `ledger` is the round's host facts in host order; every nested citation, premise and sealed effect
 * is host custody. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing causal KIS
 * codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'sensitive_disclosure' }>

export const projector = defineIdSlotProjector<
  'sensitive_disclosure',
  Input,
  RawFactExchangeInput,
  never,
  'ledger'
>({
  family: 'sensitive_disclosure',
  ids: {},
  transcript: 'ledger',
  sdkAliases: {},
  settle: settleCausalProofKis,
})
