/**
 * `compute_expr` route settlement (`layer: verify`): same-exchange and stored/workflow custody assembly for the
 * untouched `compute_expr` kernel (`prove-compute-expr-settlement.ts`).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleComputeExpr } from '../prove-compute-expr-settlement.ts'

export const settle: RouteSettle = async ({ core, state, input, usedPlaintexts }) =>
  settleComputeExpr(core, state, input, usedPlaintexts)
