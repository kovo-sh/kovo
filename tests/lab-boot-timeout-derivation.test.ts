// Regression pin: the whole-boot `startRunLab` deadline derives from the operator's lab budgets, so a build the
// per-build `buildTimeoutMs` still allows is never aborted by a fixed outer boot timeout.
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { registerMountedRepoReader } from '../src/server/core/ports/storage-boundary-ports.ts'
import type { Execution } from '../src/server/execution.ts'
import { labBootTimeoutMs } from '../src/server/lab-runner.ts'
import type { LabConfig } from '../src/server/lab-proxy.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { Store } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
delete process.env.DOCKER_HOST
registerMountedRepoReader({
  listMountedRepos: () => [],
  projectReposDir: (dataDir, projectId) => `${dataDir}/${projectId}`,
})

const BOOT_OVERHEAD_MS = 120_000

test(
  'lab boot deadline covers every declared build plus health and boot overhead',
  { timeout: 5_000 },
  () => {
    assert.equal(labBootTimeoutMs({}), 120_000 + 30_000 + BOOT_OVERHEAD_MS)
    const longBuild = labBootTimeoutMs({ buildTimeoutMs: 15 * 60_000, healthTimeoutMs: 180_000 })
    assert.equal(longBuild, 15 * 60_000 + 180_000 + BOOT_OVERHEAD_MS)
    const stack = labBootTimeoutMs({
      buildTimeoutMs: 200_000,
      services: [{ name: 'api' }, { name: 'worker' }, { name: 'db', image: 'postgres:16' }],
    })
    assert.equal(stack, 3 * 200_000 + 30_000 + BOOT_OVERHEAD_MS)
  },
)

test(
  'startRunLab boot signal outlasts a configured long build deadline',
  { timeout: 5_000 },
  async t => {
    const runId = 'run_lab_boot_deadline'
    const labConfig: LabConfig = {
      enabled: true,
      buildTimeoutMs: 15 * 60_000,
      healthTimeoutMs: 180_000,
    }
    const requested: number[] = []
    const realTimeout = AbortSignal.timeout.bind(AbortSignal)
    t.mock.method(AbortSignal, 'timeout', (ms: number) => {
      requested.push(ms)
      return realTimeout(ms)
    })
    t.after(() => runAllRunDisposers(runId))
    const store = {
      directory: '/nonexistent-kovo-data',
      run: (id: string) => ({ id, projectId: 'proj_lab' }),
      project: () => ({ id: 'proj_lab', environment: 'local-lab', labConfig }),
    } as unknown as Store
    let bootSignal: AbortSignal | undefined
    const labRunner = {
      startLabTarget: async (params: { runId: string; signal?: AbortSignal }) => {
        bootSignal = params.signal
        return { targetId: 't', runId: params.runId, origin: 'http://127.0.0.1:1', healthPath: '/' }
      },
      stopLabTarget: async () => {},
    }
    const ctx: ActionContext = createActionContext({
      store: () => store,
      execution: () => ({ labRunner }) as unknown as Execution,
    })

    await labRpc.startRunLab(ctx, { runId })

    assert.ok(bootSignal, 'startRunLab passes a boot signal')
    assert.equal(bootSignal.aborted, false)
    assert.deepEqual(requested, [labBootTimeoutMs(labConfig)])
    assert.ok(
      requested[0]! > labConfig.buildTimeoutMs!,
      'boot deadline outlasts the per-build deadline',
    )
  },
)
