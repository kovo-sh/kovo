/**
 * Whoever reads the captures of a lab says whose, checked by `tsc` only (type-only; never executed): left out, the copy
 * once meant the original lab. If it may be left out again, the `@ts-expect-error` goes unused (TS2578).
 */
import type { LabRunner } from '../../src/server/lab-runner.ts'

declare const runner: Pick<LabRunner, 'extPlaneCapturesFor'>
declare const runId: string

runner.extPlaneCapturesFor(runId, null)
runner.extPlaneCapturesFor(runId, 'f1')
// @ts-expect-error whoever wants the lab's own captures says so
runner.extPlaneCapturesFor(runId)
