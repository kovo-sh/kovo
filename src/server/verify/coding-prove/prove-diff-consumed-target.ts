/**
 * Same-target destructive control guard of one host-ordered differential (`layer: verify`, no wire I/O): `runDiffArms`
 * (`prove-diff.ts`) runs `control` before `probe` on the same `setup` value, so a control `DELETE` that succeeded
 * against the exact URL the probe then deletes consumed the probe's target (`204` then `404`): the probe can only
 * read the control's own deletion, never the boundary it was written to test.
 *
 * The refusal reads host-recorded wire facts only (method, origin, path + query, status) and fires only on that
 * consumed signature: a denied control `DELETE` (a wrong-factor step-up control, `4xx`) left the target in place,
 * and distinct targets or a non-`DELETE` control proceed untouched. A probe that answered `404` / `410` after the
 * control's success never confirms, so failing it closed as `sandbox_api_misuse` costs no verdict and returns the fix.
 */
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

type ArmExchange = Pick<RecordedProveExchange, 'method' | 'origin' | 'pathAndQuery' | 'status'>

const isDelete = (e: ArmExchange): boolean => e.method.toUpperCase() === 'DELETE'
const isSuccess = (status: number): boolean => status >= 200 && status < 300
/** The probe's "already gone" answer: `404 Not Found` or `410 Gone`. */
const isGone = (status: number): boolean => status === 404 || status === 410

/**
 * The actionable refusal reason when the control's successful `DELETE` consumed the probe's same-target `DELETE`
 * (`null`: the arms target distinct resources, the control was denied, or either arm is not a `DELETE`).
 */
export function consumedDeleteTargetReason(
  control: ArmExchange | null,
  probe: ArmExchange,
): string | null {
  if (control === null || !isDelete(control) || !isDelete(probe)) return null
  if (control.origin !== probe.origin || control.pathAndQuery !== probe.pathAndQuery) return null
  if (!isSuccess(control.status) || !isGone(probe.status)) return null
  return (
    `control DELETE ${control.pathAndQuery} (${control.status}) consumed the probe's target before the probe ran ` +
    `(probe DELETE ${probe.pathAndQuery} answered ${probe.status}): give each arm its own target — create two ` +
    'resources in setup and return both ids from their create responses ' +
    '(setup: async () => ({ controlId: await create(), probeId: await create() }), then control: s => delete s.controlId, ' +
    'probe: s => delete s.probeId), so the control deletes a disposable twin, never the probe target'
  )
}
