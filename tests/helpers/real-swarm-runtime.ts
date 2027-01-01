/**
 * The runtime an agent works in (`MinimalSwarmRuntime`), for a test that needs one: that of a real run
 * (`seam-scan-runtime.ts`: its store, grant, broker, kernel port, surface ledger and source checkout), closed when the test
 * ends. What a test reads back is what the product stored or counted. Its model, target app and clock are the outside.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { HostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import {
  buildCodingSwarmRuntimeFromSeam,
  type SeamCodingSwarmRuntime,
} from '../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { V9EngineHttpRequest } from '../../src/server/engine/live-egress.ts'
import {
  createWorkerShellPool,
  type WorkerShellPool,
} from '../../src/server/engine/worker-shell-pool.ts'
import type { Store } from '../../src/server/store.ts'
import { inlineSandboxExecResult } from './sandbox-exec-result.ts'
import {
  createSeamScanRuntime,
  type SeamScanPersonaWire,
  type SeamScanRuntime,
  type SeamScanRuntimeOptions,
} from './seam-scan-runtime.ts'
import { SOURCE_REPO_DIR } from './source-repo.ts'

/** Where a run's target would be: nothing listens there. */
const IDLE_TARGET = 'http://127.0.0.1:9'

export interface RealSwarmRuntimeOptions extends Partial<SeamScanRuntimeOptions> {
  /** The clock every part that takes the runtime reads; absent => the live one. */
  readonly clock?: HostRuntime
  /** What a worker's container prints for a command; absent => workers have no container. */
  readonly container?: (command: string) => string
}

export interface RealSwarmRuntime {
  readonly rt: SeamScanRuntime
  readonly runId: string
  readonly store: Store
  /** What the run counted since it was opened. */
  counted(): Map<string, number>
  /**
   * A second runtime of the same run, with a listener on its requests (one per test): `sent` has each one as the engine
   * hands it to the run's own transport, which then sends it.
   */
  watchSends(): {
    readonly rt: SeamCodingSwarmRuntime
    readonly sent: readonly V9EngineHttpRequest[]
  }
  /** The leads the run stored, oldest first: where each came from, and whether the Root or a child posted it. */
  leads(): { readonly source: unknown; readonly mode: string | undefined }[]
}

/** An account whose credential nobody reads. */
export const account = (tenant: string | null, role = 'member'): SeamScanPersonaWire => ({
  headers: { authorization: `Bearer token-of-${tenant}-${role}` },
  ...{ tenant, role },
})

/** The run's pool of worker containers over a scripted container program. */
const shellPoolOver = (container: (command: string) => string): WorkerShellPool =>
  createWorkerShellPool({
    ...{ assignmentId: 'scripted', runId: 'scripted', reposDir: SOURCE_REPO_DIR, capacity: 6 },
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => {},
    backend: {
      openSession: async () => ({
        shellExec: async ({ command }) => inlineSandboxExecResult({ stdout: container(command) }),
        close: async () => {},
      }),
    },
  })

/** `t`: a test, or the `{ after }` of a file whose cases share one run. */
export async function realSwarmRuntime(
  t: { readonly after: (close: () => Promise<void>) => void },
  { clock, container, ...opts }: RealSwarmRuntimeOptions = {},
): Promise<RealSwarmRuntime> {
  const workerShellPool = container ? shellPoolOver(container) : undefined
  const cell = await createSeamScanRuntime({
    target: IDLE_TARGET,
    ...(workerShellPool ? { workerShellPool } : {}),
    ...opts,
  })
  const { seam, run } = cell.cell
  let closeWatched = async (): Promise<unknown> => undefined
  t.after(async () => {
    try {
      await closeWatched()
    } finally {
      await cell.dispose()
      await workerShellPool?.close()
    }
  })
  const store = seam.storage as Store
  const opened = cell.counters()
  return {
    rt: clock ? Object.assign(cell, { hostRuntime: clock }) : cell,
    ...{ runId: run.id, store },
    counted: () =>
      new Map(
        Object.entries(cell.counters()).flatMap(([name, n]) => {
          const since = n - (opened[name] ?? 0)
          return since === 0 ? [] : [[name, since] as const]
        }),
      ),
    watchSends: () => {
      const transport = seam.v9Transport!
      const sent: V9EngineHttpRequest[] = []
      const bridge = buildCodingSwarmRuntimeFromSeam(
        {
          ...seam,
          transcript: { ...seam.transcript!, sessionId: randomUUID() },
          v9Transport: async request => {
            sent.push(request)
            return await transport(request)
          },
        },
        { id: run.id },
      )
      closeWatched = () => bridge.close()
      return { rt: bridge.runtime, sent }
    },
    leads: () =>
      store.client
        .prepare(
          "SELECT source, body FROM board_messages WHERE run_id = ? AND kind = 'lead' ORDER BY seq",
        )
        .all(run.id)
        .map(({ source, body }) => ({ source, mode: /^\[\S+ \S+ \((\w+)\)/.exec(`${body}`)?.[1] })),
  }
}
