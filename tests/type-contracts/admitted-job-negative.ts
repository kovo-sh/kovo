/**
 * Compile-time contract (type-only; never executed; checked by `tsconfig.json`): a broker grant is built only for a job
 * that `ActiveJobs.admit` registered, and the planner ends a worker only with a text whose secrets are hidden. If a
 * plain object or text is ever accepted again, the directive goes unused and `tsc` fails with TS2578.
 */
import type { HiddenText } from '../../src/server/core/redact/hidden-text.ts'
import type { ActiveJobs } from '../../src/server/orchestration/active-jobs.ts'
import type { ExecActiveJob } from '../../src/server/orchestration/exec-exchange.ts'
import type { PatchWorkflowHost } from '../../src/server/orchestration/execution-patch-workflow.ts'
import type { ExecReconPlannerHost } from '../../src/server/orchestration/planner/exec-recon-planner-state.ts'
import type { Assignment, Run } from '../../src/server/store.ts'
import type { ExecVerifyHost } from '../../src/server/verify/inline/exec-verify.ts'

declare const run: Run
declare const plain: ExecActiveJob
declare const admitted: ReturnType<ActiveJobs['admit']>
declare const patch: PatchWorkflowHost
declare const planner: ExecReconPlannerHost
declare const verifier: ExecVerifyHost
const origins: ReadonlySet<string> = new Set()

patch.buildGrant(admitted, run, origins)
planner.buildGrant(admitted, run, origins)
verifier.buildGrant(admitted, run, origins)
// @ts-expect-error an unregistered patch retest gets no grant
patch.buildGrant(plain, run, origins)
// @ts-expect-error an unregistered planner job gets no grant
planner.buildGrant(plain, run, origins)
// @ts-expect-error an unregistered verification job gets no grant
verifier.buildGrant(plain, run, origins)

declare const worker: Assignment
declare const hidden: HiddenText
declare const text: string
planner.completeWorker(worker, run, hidden, ['evidence'])
// @ts-expect-error plain text may hold a secret
planner.completeWorker(worker, run, text, ['evidence'])
