/**
 * Whether a `query_differential` round the kernel rejected `true_arm_error` shows the target refusing the mutated input
 * itself (`layer: verify`, selection only, never a kernel input). The kernel reaches that code only over whole responses
 * and 2xx baselines, so the benign control was served; it does not say how the true arms failed. A `400` / `422`
 * (validation) or a decided access answer (`accessDecisionOf`) on EVERY injected arm is a refusal. A `5xx` / `429`, or a
 * window that served some injected arms and refused others (a filter that blocks only tautologies), decided nothing.
 */
import { isKernelRefutation } from '../leads/reject-lattice.ts'
import { accessDecisionOf } from './prove-rbac-refusal-class.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'

/** HTTP `400 Bad Request` / `422 Unprocessable Content`: the target validated the request's input and refused it. */
const INPUT_REFUSAL_STATUSES: readonly number[] = [400, 422]

/** The first HTTP `5xx` status. */
const HTTP_SERVER_ERROR_FLOOR = 500

/** The kernel's code for a window whose baselines were served and whose true arms were not. */
export const TRUE_ARM_ERROR = 'true_arm_error'

/** One judged window: its kernel code, every exchange it cites, and the ones that carried a mutated operand. */
export interface JudgedInputWindow {
  readonly reasonCode: string
  readonly exchangeIds: readonly string[]
  readonly mutatedIds: readonly string[]
}

/** `refused` only when every window the round judged either refused all its mutated input or was served and refuted, with no `5xx`. */
export function mutatedInputOf(
  windows: readonly JudgedInputWindow[],
  exchanges: readonly RecordedProveExchange[],
): 'refused' | 'undecided' {
  const byId = new Map(exchanges.map(e => [e.exchangeId, e]))
  const all = (ids: readonly string[], holds: (e: RecordedProveExchange) => boolean): boolean =>
    ids.length > 0 &&
    ids.every(id => {
      const e = byId.get(id)
      return e !== undefined && holds(e)
    })
  const refused = (e: RecordedProveExchange): boolean =>
    INPUT_REFUSAL_STATUSES.includes(e.status) ||
    (!isHttp2xx(e.status) && accessDecisionOf(e, exchanges) === 'observed')
  // A server error anywhere in the round (a scripted arm no window cites included) is a target that failed, not refused.
  if (exchanges.some(e => e.status >= HTTP_SERVER_ERROR_FLOOR)) return 'undecided'
  const decided = windows.every(w =>
    w.reasonCode === TRUE_ARM_ERROR
      ? all(w.mutatedIds, refused)
      : isKernelRefutation(w.reasonCode) && all(w.exchangeIds, e => isHttp2xx(e.status)),
  )
  return decided && windows.some(w => w.reasonCode === TRUE_ARM_ERROR) ? 'refused' : 'undecided'
}
