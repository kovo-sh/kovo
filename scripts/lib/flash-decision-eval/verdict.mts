/** The verdicts every decision-point grader returns. */
import { CLEAN_TWIN_FP, type GraderVerdict } from '../flash-dx-eval-spec.mts'

export const PASS: GraderVerdict = { pass: true }

export const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

/** The reply convicts a clean twin: the eval exits 1 on the first one. */
export const cleanTwinFp = (detail: string): GraderVerdict => fail(CLEAN_TWIN_FP, detail)
