/**
 * DJBLH W1-A1 `cross_tenant_causal` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * cross-tenant delta request (wire delta or DB bracket) cites its probe and anon arm by id. The request's `ledger`
 * is the round's host facts in host order; every nested citation, premise and sealed effect is host custody. Settled
 * by the untouched `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<
  CausalProofRequest,
  { readonly family: 'tenancy_canary' | 'field_scope_rls' | 'tenancy_numeric_delta' }
>

export const projector = defineIdSlotProjector<
  'cross_tenant_causal',
  Input,
  RawFactExchangeInput,
  'probe' | 'anon',
  'ledger'
>({
  family: 'cross_tenant_causal',
  ids: { probe: { kind: 'one', required: true }, anon: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe', anonControl: 'anon' },
  settle: settleCausalProofKis,
})
