// Rung-1 guard: overlapping `startRunLab` calls during an in-flight boot (and a failed relaunch) must never tear
// down the out-of-root FS sentinel that an active lab boot / running stack is bind-mounted to.
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import test from 'node:test'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { registerMountedRepoReader } from '../src/server/core/ports/storage-boundary-ports.ts'
import type { Execution } from '../src/server/execution.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { Store } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
delete process.env.DOCKER_HOST
registerMountedRepoReader({
  listMountedRepos: () => [],
  projectReposDir: (dataDir, projectId) => `${dataDir}/${projectId}`,
})

interface Deferred {
  resolve: () => void
  reject: (err: Error) => void
}

function harness(runId: string) {
  const mounts: LabFsSentinelMount[] = []
  const pending: Deferred[] = []
  const stopped: string[] = []
  const store = {
    directory: '/nonexistent-kovo-data',
    run: (id: string) => ({ id, projectId: 'proj_lab' }),
    project: () => ({ id: 'proj_lab', environment: 'local-lab', labConfig: { enabled: true } }),
  } as unknown as Store
  const labRunner = {
    startLabTarget: (params: { runId: string; fsSentinelMount: LabFsSentinelMount }) => {
      mounts.push(params.fsSentinelMount)
      return new Promise((resolve, reject) => {
        pending.push({
          resolve: () =>
            resolve({
              targetId: 't',
              runId: params.runId,
              origin: 'http://127.0.0.1:1',
              healthPath: '/',
            }),
          reject,
        })
      })
    },
    stopLabTarget: async (id: string) => {
      stopped.push(id)
    },
  }
  const ctx: ActionContext = createActionContext({
    store: () => store,
    execution: () => ({ labRunner }) as unknown as Execution,
  })
  const start = () => labRpc.startRunLab(ctx, { runId })
  return { ctx, mounts, pending, stopped, start }
}

test(
  'overlapping startRunLab during an in-flight boot is refused without touching the active sentinel',
  { timeout: 5_000 },
  async () => {
    const runId = 'run_inflight_overlap'
    const h = harness(runId)
    const first = h.start()
    assert.equal(h.mounts.length, 1)
    const activeDir = h.mounts[0]!.hostDir
    assert.ok(existsSync(activeDir))

    await assert.rejects(h.start(), /already starting/)
    assert.equal(h.mounts.length, 1, 'refused start never reaches startLabTarget')
    assert.ok(existsSync(activeDir), 'in-flight boot sentinel survives the overlapping start')

    h.pending[0]!.resolve()
    await first
    assert.ok(existsSync(activeDir), 'successful boot owns its sentinel')

    await labRpc.stopRunLab(h.ctx, { runId })
    assert.equal(existsSync(activeDir), false, 'lab stop releases the owned sentinel')
  },
)

test(
  'failed relaunch releases only its own sentinel; the running stack sentinel stays intact',
  { timeout: 5_000 },
  async () => {
    const runId = 'run_failed_relaunch'
    const h = harness(runId)
    const first = h.start()
    h.pending[0]!.resolve()
    await first
    const activeDir = h.mounts[0]!.hostDir

    const relaunch = h.start()
    const relaunchDir = h.mounts[1]!.hostDir
    assert.ok(
      existsSync(activeDir),
      'previous sentinel is not released before the relaunch boot resolves',
    )
    h.pending[1]!.reject(new Error('boot failed'))
    await assert.rejects(relaunch, /boot failed/)
    assert.ok(existsSync(activeDir), 'failed relaunch keeps the active sentinel')
    assert.equal(existsSync(relaunchDir), false, 'failed relaunch removes the sentinel it minted')

    // A successful relaunch swaps ownership: previous sentinel released only after the boot resolves.
    const second = h.start()
    const secondDir = h.mounts[2]!.hostDir
    h.pending[2]!.resolve()
    await second
    assert.equal(existsSync(activeDir), false)
    assert.ok(existsSync(secondDir))

    runAllRunDisposers(runId)
    assert.equal(existsSync(secondDir), false, 'run disposer releases the owned sentinel')
  },
)

test(
  'run disposed mid-boot releases the in-flight sentinel and the late boot is stopped, never re-owned',
  { timeout: 5_000 },
  async () => {
    const runId = 'run_disposed_mid_boot'
    const h = harness(runId)
    const boot = h.start()
    const inflightDir = h.mounts[0]!.hostDir
    runAllRunDisposers(runId)
    assert.equal(existsSync(inflightDir), false, 'run disposer removes the in-flight sentinel')
    h.pending[0]!.resolve()
    await assert.rejects(boot, /after its run was disposed/)
    assert.deepEqual(h.stopped, [runId])
    // The single-flight slot is free again: a fresh start proceeds.
    const again = h.start()
    assert.equal(h.mounts.length, 2)
    h.pending[1]!.resolve()
    await again
    runAllRunDisposers(runId)
    assert.equal(existsSync(h.mounts[1]!.hostDir), false)
  },
)
