/**
 * The sensors of a lab are told which copy to watch, checked by `tsc` only (type-only; never executed). If a run id
 * beside names, a hand-written object or a template's id fits again, its `@ts-expect-error` goes unused (TS2578).
 */
import type { LabForkId } from '../../src/shared/brands.ts'
import type { LabRunner } from '../../src/server/lab-runner.ts'
import type { LabForkCoordinatorDeps } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import type { LaunchedCopy } from '../../src/server/runtime/lab/lab-launched-copy.ts'
import type { vmCloneListener } from '../../src/server/runtime/lab/lab-proxy-egress-sink.ts'

declare const watch: LabForkCoordinatorDeps['watchForkSensors']
declare const copy: LaunchedCopy
declare const signal: AbortSignal
declare const runId: string
declare const forkId: LabForkId
declare const templateId: string
declare const listen: typeof vmCloneListener
declare const runner: Pick<LabRunner, 'extPlaneCapturesFor'>

void watch(copy, signal)
// @ts-expect-error a run id beside a list of names is no copy
void watch(runId, ['app-a'], signal)
const byHand = { runId, forkId, app: copy.app, containers: copy.containers }
// @ts-expect-error nor is an object written out by hand, whatever it holds
void watch(byHand, signal)

listen({ runId, vm: { kind: 'copy', forkId } })
listen({ runId, vm: { kind: 'template', templateId } })
// @ts-expect-error a template's id names no copy
listen({ runId, vm: { kind: 'copy', forkId: templateId } })

runner.extPlaneCapturesFor(runId, null)
runner.extPlaneCapturesFor(runId, 'f1')
// @ts-expect-error whoever wants the lab's own captures says so
runner.extPlaneCapturesFor(runId)
