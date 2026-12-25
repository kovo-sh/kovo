/** The one factory of a workspace-less, unbounded `runMinimalCodingWorker` session (override `runway` to bind a budget). */
import { hostOnlyPlaneOf } from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import type { MinimalWorkerOptions } from '../../src/server/engine/coding-swarm/worker-loop.ts'

export const hostOnlySession = (
  scratchDir: string,
): Pick<MinimalWorkerOptions, 'scratchDir' | 'executionPlane' | 'runway'> => ({
  scratchDir,
  executionPlane: { kind: 'host_only', hostPlane: hostOnlyPlaneOf(scratchDir) },
  runway: { kind: 'unbounded' },
})
