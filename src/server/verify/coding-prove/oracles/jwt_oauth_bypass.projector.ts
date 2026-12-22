/**
 * DJBLH W1-A1 `jwt_oauth_bypass` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the JWT /
 * OAuth bypass request cites its forged probe by id; carrier, forgery and control are sealed custody. The request's
 * `ledger` is the round's host facts in host order; every nested citation, premise and sealed effect is host
 * custody. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data
 * only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'jwt_oauth_bypass' }>

export const projector = defineIdSlotProjector<
  'jwt_oauth_bypass',
  Input,
  RawFactExchangeInput,
  'probe',
  'ledger'
>({
  family: 'jwt_oauth_bypass',
  ids: { probe: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe' },
  settle: settleCausalProofKis,
})
