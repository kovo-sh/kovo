// Regression pin: the whole-boot `startRunLab` deadline derives from the operator's lab budgets, so a build the
// per-build `buildTimeoutMs` still allows is never aborted by a fixed outer boot timeout.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { labConfigOfProject } from '../src/server/app/rpc/lab-config-of-project.ts'
import { labConfigSchema } from '../src/domain.ts'
import { Execution } from '../src/server/execution.ts'
import { labBootTimeoutMs, LabRunner } from '../src/server/lab-runner.ts'
import type { LabConfig } from '../src/server/lab-proxy.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
delete process.env.DOCKER_HOST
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
    const labConfig = {
      enabled: true,
      image: 'node:24-bookworm-slim',
      startCommand: 'node /app/server.js',
      internalPort: 8080,
      healthPath: '/health',
      buildTimeoutMs: 15 * 60_000,
      healthTimeoutMs: 180_000,
    } satisfies LabConfig
    const requested: number[] = []
    const realTimeout = AbortSignal.timeout.bind(AbortSignal)
    t.mock.method(AbortSignal, 'timeout', (ms: number) => {
      requested.push(ms)
      return realTimeout(ms)
    })
    let bootSignal: AbortSignal | undefined
    let atBoot: readonly number[] = []
    class WatchedRunner extends LabRunner {
      override startLabTarget(params: Parameters<LabRunner['startLabTarget']>[0]) {
        bootSignal = params.signal
        atBoot = [...requested]
        return super.startLabTarget(params)
      }
    }
    // Short, so that the proxy's socket paths fit under it.
    const workspace = mkdtempSync('/tmp/klb-')
    const env = withEnv({ KOVO_TMPDIR: workspace, TMPDIR: workspace })
    const { docker, listSqliteFiles } = bootedLabEngine(t)
    const labRunner = new WatchedRunner({
      ...{ docker, listSqliteFiles, stateDir: join(workspace, 'state') },
    })
    const closes: (() => void)[] = []
    const { store, projectId } = realRunStore(close => void closes.push(close), {
      project: { labConfig },
      runs: [runId],
    })
    const repo = join(projectReposDir(store.directory, projectId), 'acme', 'api')
    mkdirSync(repo, { recursive: true })
    writeFileSync(join(repo, 'server.js'), '')
    const execution = new Execution(store, { labRunner, deterministicOnly: true })
    t.after(async () => {
      runAllRunDisposers(runId)
      await execution.stop()
      await labRunner.stopAll()
      for (const close of closes) close()
      env[Symbol.dispose]()
      rmSync(workspace, { recursive: true, force: true })
    })
    const ctx: ActionContext = createActionContext({
      store: () => store,
      execution: () => execution,
    })

    await labRpc.startRunLab(ctx, { runId })

    assert.ok(bootSignal, 'startRunLab passes a boot signal')
    assert.equal(bootSignal.aborted, false)
    assert.deepEqual(atBoot, [labBootTimeoutMs(labConfig)])
    assert.ok(
      atBoot[0]! > labConfig.buildTimeoutMs,
      'boot deadline outlasts the per-build deadline',
    )
  },
)

test('every lab setting of a project reaches the lab runner, and one that is not set is left out', () => {
  const service = {
    ...{ name: 'db', image: 'postgres:16', dockerfile: 'db/Dockerfile', startCommand: 'postgres' },
    ...{ internalPort: 5432, healthPath: '/up', env: { MODE: 'b' }, memoryLimit: '1g', cpus: '2' },
    ...{ pidsLimit: 64, dependsOn: ['cache'] },
  }
  const set = {
    ...{ enabled: true, repo: 'acme/api', startCommand: 'node .', dockerfile: 'Dockerfile' },
    ...{
      dockerComposeFile: 'compose.yml',
      healthPath: '/health',
      internalPort: 8080,
      image: 'node:24',
    },
    ...{
      env: { MODE: 'a' },
      buildTimeoutMs: 1_000,
      healthTimeoutMs: 2_000,
      memoryLimit: '2g',
      cpus: '1',
    },
    ...{ pidsLimit: 128, services: [service, { name: 'cache' }], seedRecipe: 'seed-recipe.json' },
    ...{ iastEnabled: false, iastRuntime: 'node' },
  }
  const stored = labConfigSchema.parse({ ...set, allowPublicRegistryDeps: false })
  assert.deepEqual(labConfigOfProject(stored), set)
  const unset = labConfigOfProject(labConfigSchema.parse({ image: undefined, services: undefined }))
  assert.deepEqual(Object.keys(unset), ['enabled', 'healthPath'])
})
