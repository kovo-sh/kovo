/**
 * DJBLH W1-A1 `intra_tenant_role_causal` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * intra-tenant role request (`intra_tenant_rbac` / `repeated_transition`) cites its probe by id. The request's
 * `ledger` is the round's host facts in host order; every nested citation, premise and sealed effect is host
 * custody. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data
 * only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<
  CausalProofRequest,
  { readonly family: 'intra_tenant_rbac' | 'repeated_transition' }
>

export const projector = defineIdSlotProjector<
  'intra_tenant_role_causal',
  Input,
  RawFactExchangeInput,
  'probe',
  'ledger'
>({
  family: 'intra_tenant_role_causal',
  ids: { probe: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe' },
  settle: settleCausalProofKis,
})
