/** What the real state-change approver of a worker's grant answers when it wants to send a plain POST. */
import { randomUUID } from 'node:crypto'
import type { TestContext } from 'node:test'
import type { ApprovalPolicy } from '../../src/domain/approval.ts'
import { isLabProject } from '../../src/domain/project-inputs.ts'
import type { CanonicalOrigin } from '../../src/server/core/ports/floor-and-load.ts'
import { Execution } from '../../src/server/execution.ts'
import { grantStateChangeApprover } from '../../src/server/orchestration/execution-grants.ts'
import { realRunStore } from './real-run-store.ts'

/** `approved`, or the reason of the refusal, for a new worker of a stored run. */
export function workerPostDecision(
  execution: Execution,
  runId: string,
  origin: CanonicalOrigin,
): string {
  const { storage } = execution
  const run = storage.run(runId)
  const assignment = storage.makeWorker(run, 'investigation', undefined, 'Worker', 'Send one POST')
  using scope = new DisposableStack()
  const job = execution.active.admit(scope, { assignment }, [origin], {
    controller: new AbortController(),
    holdsWorkerSlot: true,
  })
  const project = storage.project(run.projectId)
  const isLab = isLabProject(project)
  const approve = grantStateChangeApprover(execution, job, run, project, isLab, () => [])
  const decision = approve(origin, 'POST', '/api/items', { body: '{"note":"qa"}' })
  return decision.kind === 'approved' ? 'approved' : decision.reason
}

/** The same for a new Tier 3 run of a project that starts from `origin`. */
export function newRunPostDecision(
  t: Pick<TestContext, 'after'>,
  asked: {
    readonly origin: CanonicalOrigin
    readonly approvalPolicy: ApprovalPolicy
    /** Another site the project starts from; a public one makes it no lab project. */
    readonly otherSite?: string
  },
): string {
  const { origin, approvalPolicy, otherSite } = asked
  const id = randomUUID()
  const { store } = realRunStore(fn => t.after(fn), {
    runs: [{ id, capabilityTier: 3, approvalPolicy }],
    project: { seeds: otherSite === undefined ? [origin] : [origin, otherSite] },
  })
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(() => execution.stop())
  return workerPostDecision(execution, id, origin)
}
