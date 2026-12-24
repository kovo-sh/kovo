/**
 * `query_differential` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel input is one
 * host-sealed differential round, the first-order six-arm window or the host-randomized `store_then_trigger` schedule, so
 * the whole round is sealed host custody. Settled by the untouched kernel adapter, returned verbatim and captured by
 * its KIS codec (Tier 1 offline replay and diagnosis only: `kis-query-differential-capsule.ts`). Data only.
 */
import type { QueryDiffRound } from '../../../kernel/causal/adapters/observational-quotient-adapter.ts'
import { settleQueryDifferentialRound } from '../../../kernel/index.ts'
import { captureQueryDifferentialSnapshot } from '../../replay/kis-query-differential-capsule.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'query_differential',
  { readonly round: QueryDiffRound },
  never,
  ReturnType<typeof settleQueryDifferentialRound>
>({
  family: 'query_differential',
  inputs: { round: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: ({ round }, _kernel, meta) => {
    const verdict = settleQueryDifferentialRound(round)
    return {
      kind: 'kis',
      snapshot: captureQueryDifferentialSnapshot(round, verdict, meta),
      verdict,
    }
  },
})
