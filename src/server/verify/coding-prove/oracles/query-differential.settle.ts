/**
 * `query_differential` route settlement (`layer: verify`): the round's boolean pairs (host-replayed base / second pair /
 * untried styles when missing) judged by the untouched non-authz custody kernel (`prove-query-diff-settlement.ts`).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleQueryDifferential } from '../prove-query-diff-settlement.ts'

export const settle: RouteSettle = async ({ core, state, input, usedPlaintexts }) =>
  settleQueryDifferential(core, state, input, usedPlaintexts)
