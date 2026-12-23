/**
 * The ONE relay of a refused `kernel.evaluateCausalProof` request onto a settlement rejection (`layer: verify`): its
 * typed UNSAT rides the rejection by shape (an obligation diff or the kernel's `CausalPrimitiveMiss`), never only as
 * hint prose. Pure: the kernel decided the verdict, nothing here re-reads evidence.
 */
import type { CausalPrimitiveMiss } from '../../kernel/causal/evaluator-helpers.ts'
import type { CausalProofFacadeResult } from '../../kernel/index.ts'
import { type SettlementRejection, withObligationUnsat } from './prove-terminal-evidence.ts'

/** The kernel's typed UNSAT of a refused causal request. */
export type CausalMissUnsat = Extract<CausalProofFacadeResult, { readonly ok: false }>['unsat']

/** A stage move only the host could make (it draws every mint), so no worker-facing surface names it. */
const HOST_ONLY_MOVE = 'redraw_host_entropy' satisfies CausalPrimitiveMiss['nextMove']

/** The next moves a worker can act on (a host-only stage move is dropped). */
export type WorkerCausalMove = Exclude<CausalPrimitiveMiss['nextMove'], typeof HOST_ONLY_MOVE>

/** The worker's move of a primitive miss (`null`: only the host could make it). */
export const workerMoveOf = (
  miss: Pick<CausalPrimitiveMiss, 'nextMove'>,
): WorkerCausalMove | null => (miss.nextMove === HOST_ONLY_MOVE ? null : miss.nextMove)

/** The hint's `; next move: <moves>` tail, verbatim (`''`: no move a worker can make). */
export function nextMoveClause(moves: readonly string[]): string {
  const own = moves.filter(m => m !== HOST_ONLY_MOVE)
  return own.length === 0 ? '' : `; next move: ${own.join(', ')}`
}

/**
 * Attach the typed UNSAT of a causal miss to its rejection: an obligation diff (with its arm citations) or the
 * primitive miss, both verbatim. A family gate miss (`adapter`) names no primitive and keeps the rejection as is.
 */
export function withCausalUnsat<C extends string>(
  rejection: SettlementRejection<C>,
  unsat: CausalMissUnsat,
):
  | ReturnType<typeof withObligationUnsat<C>>
  | (SettlementRejection<C> & { readonly primitiveMiss: CausalPrimitiveMiss }) {
  if ('cause' in unsat) return withObligationUnsat(rejection, unsat)
  return unsat.kind === 'primitive' ? { ...rejection, primitiveMiss: unsat } : rejection
}
