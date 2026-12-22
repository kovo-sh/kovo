/**
 * DJBLH W1-A1 `temporal_revocation` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * revocation request cites the revoke and the post-revoke replay by id. The request's `ledger` is the round's host
 * facts in host order; every nested citation, premise and sealed effect is host custody. Settled by the untouched
 * `kernel.evaluateCausalProof` and captured by the existing causal KIS codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'temporal_revocation' }>

export const projector = defineIdSlotProjector<
  'temporal_revocation',
  Input,
  RawFactExchangeInput,
  'revoke' | 'postRevokeReplay',
  'ledger'
>({
  family: 'temporal_revocation',
  ids: {
    revoke: { kind: 'one', required: true },
    postRevokeReplay: { kind: 'one', required: true },
  },
  transcript: 'ledger',
  sdkAliases: { setup: 'revoke', probe: 'postRevokeReplay' },
  settle: settleCausalProofKis,
})
