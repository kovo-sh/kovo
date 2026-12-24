/**
 * `compute_expr` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel input is the host's
 * sealed `algebraic_eval` round (its ledger, the benign control, every challenge with both host-replayed twins, the actor
 * boundary), so every field is sealed host custody. Settled by the untouched kernel adapter; its whole result (the
 * minted verdict or the typed miss) is returned beside `confirmed` (no KIS codec captures this family yet). Data only.
 */
import type { AlgebraicEvalRound } from '../../../kernel/causal/adapters/algebraic-eval-adapter.ts'
import { settleAlgebraicEvalRound } from '../../../kernel/index.ts'
import type { AlgebraicEvalRelay } from '../../inline/non-authz-dispatch.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'compute_expr',
  AlgebraicEvalRound,
  never,
  AlgebraicEvalRelay
>({
  family: 'compute_expr',
  inputs: {
    ledger: 'required',
    probe: 'required',
    slot: 'required',
    frame: 'optional',
    control: 'required',
    challenges: 'required',
    actorBoundary: 'required',
  },
  pointers: {},
  sdkAliases: {},
  settle: round => {
    const result = settleAlgebraicEvalRound(round)
    return { kind: 'direct', verdict: result.ok ? result.verdict : { ...result, confirmed: false } }
  },
})
