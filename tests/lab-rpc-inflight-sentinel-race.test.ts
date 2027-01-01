// Rung-1 guard: overlapping `startRunLab` calls during an in-flight boot (and a failed relaunch) must never tear
// down the out-of-root FS sentinel that an active lab boot / running stack is bind-mounted to.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { Execution } from '../src/server/execution.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
delete process.env.DOCKER_HOST
interface Deferred {
  resolve: () => void
  reject: (err: Error) => void
}

/** The lab RPCs of a stored run, over the real runner and a container engine that holds each boot until the test lets it go. */
function harness(t: TestContext, runId: string) {
  const mounts: LabFsSentinelMount[] = []
  const pending: Deferred[] = []
  const stopped: string[] = []
  // Short, so that the proxy's socket paths fit under it.
  const workspace = mkdtempSync('/tmp/klr-')
  const env = withEnv({ KOVO_TMPDIR: workspace, TMPDIR: workspace })
  const engine = bootedLabEngine(t)
  let boot = Promise.resolve()
  /** The first boot has asked for the app's container. */
  const launching = Promise.withResolvers<void>()
  const docker: DockerRunner = async (args, signal, role) => {
    // The app's own container: every other one of a lab is labelled with its role.
    if (args[0] === 'run' && !args.some(arg => arg.startsWith('dev.kovo.role='))) {
      launching.resolve()
      await boot
    }
    return engine.docker(args, signal, role)
  }
  class WatchedRunner extends LabRunner {
    override startLabTarget(params: Parameters<LabRunner['startLabTarget']>[0]) {
      assert.ok(params.fsSentinelMount)
      mounts.push(params.fsSentinelMount)
      const held = Promise.withResolvers<void>()
      boot = held.promise
      boot.catch(() => {})
      pending.push(held)
      return super.startLabTarget(params)
    }
    override stopLabTarget(id: string) {
      stopped.push(id)
      return super.stopLabTarget(id)
    }
  }
  const { listSqliteFiles } = engine
  const labRunner = new WatchedRunner({
    ...{ docker, listSqliteFiles, stateDir: join(workspace, 'state') },
  })
  const closes: (() => void)[] = []
  const { store, projectId } = realRunStore(close => void closes.push(close), {
    project: {
      environment: 'local-lab',
      labConfig: {
        ...{ enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node /app/server.js' },
        ...{ internalPort: 8080, healthPath: '/health' },
      },
    },
    runs: [runId],
  })
  const repo = join(projectReposDir(store.directory, projectId), 'acme', 'api')
  mkdirSync(repo, { recursive: true })
  writeFileSync(join(repo, 'server.js'), '')
  const execution = new Execution(store, { labRunner, deterministicOnly: true })
  t.after(async () => {
    for (const held of pending) held.resolve()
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
  const start = () => labRpc.startRunLab(ctx, { runId })
  return { ctx, mounts, pending, stopped, start, launching: launching.promise }
}

test(
  'overlapping startRunLab during an in-flight boot is refused without touching the active sentinel',
  { timeout: 5_000 },
  async t => {
    const runId = 'run_inflight_overlap'
    const h = harness(t, runId)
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
  async t => {
    const runId = 'run_failed_relaunch'
    const h = harness(t, runId)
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
  async t => {
    const runId = 'run_disposed_mid_boot'
    const h = harness(t, runId)
    const boot = h.start()
    const inflightDir = h.mounts[0]!.hostDir
    await h.launching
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
