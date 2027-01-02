/**
 * A run on a lab `kovo lab boot` started borrows that lab's own mail catcher and sign-in provider
 * (`runtime/lab/lab-ext-lease.ts`) before its session opens, and hands them back once the session has closed. A run whose
 * lab runner already bound a host (a benchmark hand-off, `--seed-manifest`) keeps that one. Without a lease the run goes
 * on unbound: its mail and sign-in proofs report the missing plane, and the app keeps using the lab's own service.
 */
import { isLabProject } from '../../domain/project-inputs.ts'
import { LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS } from '../run-safety-budgets.ts'
import type { LiveRunGraph } from '../engine/live-bootstrap.ts'
import { getSharedLabRunner, peekSharedLabRunner } from '../lab-runner.ts'
import { leaseLabExtServices } from '../runtime/lab/lab-ext-lease.ts'
import type { Run } from '../store.ts'

/** What hands the borrowed records back; a no-op when none were borrowed. */
export type ReleaseRunLabExt = () => Promise<void>

const NOTHING_BORROWED: ReleaseRunLabExt = async () => undefined

export async function borrowRunLabExt(
  graph: Pick<LiveRunGraph, 'storage' | 'signal' | 'runtime'>,
  run: Pick<Run, 'id' | 'projectId'>,
): Promise<ReleaseRunLabExt> {
  const { storage, signal, runtime } = graph
  if (!isLabProject(storage.project(run.projectId))) return NOTHING_BORROWED
  if (peekSharedLabRunner()?.extPlaneCapturesFor(run.id, null).kind === 'bound')
    return NOTHING_BORROWED
  const event = (message: string, detail: Record<string, unknown>): void => {
    storage.event(run.id, 'lab.ext_services.lease', message, detail)
  }
  const failed = (err: unknown): void =>
    event("The lab's mail and sign-in records are not available to this run.", {
      lease: 'failed',
      reason: err instanceof Error ? err.message : String(err),
    })
  try {
    const lease = await leaseLabExtServices({
      dataDir: storage.directory,
      projectId: run.projectId,
      nowMs: runtime.wallNow,
      timeoutMs: LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS,
      signal,
      onFailure: failed,
    })
    if (lease.kind !== 'leased') {
      if (lease.kind !== 'none')
        event("The lab's mail and sign-in records are not available to this run.", {
          lease: lease.kind,
        })
      return NOTHING_BORROWED
    }
    const runner = getSharedLabRunner()
    // The server cannot inspect the lab's containers (docker-proxy), so no container sensor is attached: `no_lab`.
    await runner.bindExternalServices(run.id, lease.binding, { kind: 'no_lab' }, signal)
    try {
      event("The run uses the lab's own mail catcher and sign-in provider.", { lease: 'leased' })
    } catch (err) {
      // The caller gets no release for a borrow that failed, so the records go back here.
      await runner.releaseExternalServices(run.id).catch((releaseErr: unknown) => {
        throw new AggregateError(
          [err, releaseErr],
          `run ${run.id}: the lab lease was not recorded and its release also failed`,
        )
      })
      throw err
    }
    return async () => {
      const sensors = await runner.releaseExternalServices(run.id)
      event("The lab's borrowed records were released.", { ebpf: sensors?.ebpf.kind ?? 'detached' })
    }
  } catch (err) {
    signal.throwIfAborted()
    failed(err)
    return NOTHING_BORROWED
  }
}
