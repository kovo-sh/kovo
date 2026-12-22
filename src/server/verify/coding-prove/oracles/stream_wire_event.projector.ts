/**
 * DJBLH W1-A1 `stream_wire_event` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): both stream
 * forms (`async_poll`, `event_plane`) cite their carrier exchange by id. The request's `ledger` is the round's host
 * facts in host order; every nested citation, premise and sealed effect is host custody. Settled by the untouched
 * `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'stream_wire_event' }>

export const projector = defineIdSlotProjector<
  'stream_wire_event',
  Input,
  RawFactExchangeInput,
  'carrier',
  'ledger'
>({
  family: 'stream_wire_event',
  ids: { carrier: { kind: 'one', required: true } },
  transcript: 'ledger',
  sdkAliases: { probe: 'carrier' },
  settle: settleCausalProofKis,
})
