/**
 * DJBLH W1-A1 `blind_exec` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the blind-exec
 * request cites its probe and literal control by id. The request's `ledger` is the round's host facts in host order;
 * every nested citation, premise and sealed effect is host custody. Settled by the untouched
 * `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'blind_exec' }>

export const projector = defineIdSlotProjector<
  'blind_exec',
  Input,
  RawFactExchangeInput,
  'probe' | 'literalControl',
  'ledger'
>({
  family: 'blind_exec',
  ids: { probe: { kind: 'one', required: true }, literalControl: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe', control: 'literalControl' },
  settle: settleCausalProofKis,
})
