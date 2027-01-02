/**
 * Whoever watches or reads a lab says which copy, checked by `tsc` only (type-only; never executed). If a run id fits
 * beside names, or the copy may be left out again, the `@ts-expect-error` goes unused (TS2578).
 */
import type { LabRunner } from '../../src/server/lab-runner.ts'
import type { LabForkCoordinatorDeps } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import type { LaunchedCopy } from '../../src/server/runtime/lab/lab-launched-copy.ts'

declare const watch: LabForkCoordinatorDeps['watchForkSensors']
declare const runner: Pick<LabRunner, 'extPlaneCapturesFor'>
declare const copy: LaunchedCopy
declare const signal: AbortSignal
declare const runId: string

void watch(copy, signal)
// @ts-expect-error a run id beside a list of names is no copy
void watch(runId, ['app-a'], signal)

runner.extPlaneCapturesFor(runId, null)
runner.extPlaneCapturesFor(runId, 'f1')
// @ts-expect-error whoever wants the lab's own captures says so
runner.extPlaneCapturesFor(runId)
