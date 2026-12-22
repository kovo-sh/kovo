/**
 * DJBLH W1-A1 `small_domain_transition` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the K6
 * small-domain transition request (intra-tenant role, or the canary-less cross-tenant form) cites its probe by
 * exchange id. The request's `ledger` is the round's host facts in host order; every nested citation, premise and
 * sealed effect is host custody. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing
 * causal KIS codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'small_domain_transition' }>

export const projector = defineIdSlotProjector<
  'small_domain_transition',
  Input,
  RawFactExchangeInput,
  'probe',
  'ledger'
>({
  family: 'small_domain_transition',
  ids: { probe: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe' },
  settle: settleCausalProofKis,
})
