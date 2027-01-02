// Proof: an operator `stopRunLab` RPC issued while `LabRunner.startLabTarget` is mid-boot (after the launch
// profile is set, before the run is registered active) must not report `stopped: true` and then leave a running
// lab behind. Real LabRunner + Docker CLI emulator; the primary `docker run` is held open to pin the window.
import assert from 'node:assert/strict'
import fs, { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import type { Execution } from '../src/server/execution.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import type { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

function gatedDocker() {
  const live = new Set<string>()
  const servers: Server[] = []
  let reachedPrimary!: () => void
  const primaryReached = new Promise<void>(resolve => (reachedPrimary = resolve))
  let releasePrimary!: () => void
  const primaryReleased = new Promise<void>(resolve => (releasePrimary = resolve))
  const runner: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    if (args[0] === 'run') {
      const name = args[args.indexOf('--name') + 1] ?? ''
      if (name.includes('-proxy-')) {
        const mountArg = args.find(arg => arg.startsWith('type=bind,source=')) ?? ''
        const dir = mountArg.slice('type=bind,source='.length, mountArg.indexOf(',target='))
        for (const file of ['proxy.sock', 'fork.sock']) {
          const server = createServer((_req, res) =>
            res.writeHead(200, { connection: 'close' }).end('ok'),
          )
          await new Promise<void>(resolve => server.listen(join(dir, file), resolve))
          servers.push(server)
        }
      } else if (!args.includes('dev.kovo.role=net-sinkhole')) {
        reachedPrimary()
        await primaryReleased
      }
      live.add(name)
      return ''
    }
    if (args[0] === 'inspect') {
      const name = args[args.length - 1] ?? ''
      const format = args[2] ?? ''
      if (!live.has(name)) throw new Error(`Error: No such container: ${name}`)
      if (format === '{{.Id}}') return 'c0000000000a1'
      if (format.includes('NetworkSettings')) return '172.18.0.2'
      if (format.includes('State.Status')) return 'running exit=0'
      if (format.includes('Labels')) return 'run-stop-mid-boot'
      return ''
    }
    if (args[0] === 'container' && args[1] === 'rm') {
      live.delete(args[args.length - 1] ?? '')
      return ''
    }
    return ''
  }
  const close = () =>
    Promise.all(
      servers.map(server => {
        server.closeAllConnections()
        return new Promise<void>(resolve => server.close(() => resolve()))
      }),
    )
  return { runner, live, primaryReached, releasePrimary, close }
}

const runId = 'run-stop-mid-boot'

/** Real LabRunner over the gated Docker emulator; the boot starts immediately and holds at the primary `docker run`. */
function startGatedBoot(t: TestContext, prefix: string) {
  const workspace = mkdtempSync(join(tmpdir(), prefix))
  const repoDir = join(workspace, 'repo')
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const docker = gatedDocker()
  const runner = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker: docker.runner,
    stateDir: join(workspace, 'state'),
  })
  const fsSentinelMount = mintLabFsSentinel({ baseDir: workspace })
  t.after(async () => {
    await runner.stopAll().catch(() => undefined)
    await docker.close()
    removeLabFsSentinel(fsSentinelMount)
    env[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  const boot = runner.startLabTarget({
    runId,
    environment: 'local-lab',
    repoDir,
    fsSentinelMount,
    labConfig: {
      enabled: true,
      image: 'node:24-bookworm-slim',
      startCommand: 'node /app/server.js',
      internalPort: 8080,
      healthPath: '/health',
      healthTimeoutMs: 2_000,
    },
    signal: AbortSignal.timeout(4_000),
  })
  const ctx: ActionContext = createActionContext({
    store: () => ({}) as unknown as Store,
    execution: () => ({ labRunner: runner }) as unknown as Execution,
  })
  return { docker, runner, fsSentinelMount, boot, ctx }
}

test(
  'stopRunLab during an in-flight boot never reports stopped while the boot still comes up',
  { timeout: 5_000 },
  async t => {
    const { docker, runner, boot, ctx } = startGatedBoot(t, 'kovo-lab-stop-mid-boot-')
    const bootOutcome = boot.then(
      handle => ({ ok: true as const, handle }),
      (err: unknown) => ({ ok: false as const, err }),
    )

    await docker.primaryReached
    assert.equal(runner.supervisor.isBooting(runId), true, 'stop lands inside the boot window')
    assert.ok(
      runner.fsSentinelMountFor(runId),
      'launch profile (FS sentinel) is set before the stop',
    )

    let stopSettled = false
    const stopping = labRpc.stopRunLab(ctx, { runId }).finally(() => (stopSettled = true))
    await new Promise<void>(resolve => setImmediate(resolve))
    assert.equal(stopSettled, false, 'the stop waits for the cancelled boot to finish its teardown')

    docker.releasePrimary()
    const stopResult = await stopping
    assert.equal(stopResult.stopped, true)
    assert.equal(
      docker.live.size,
      0,
      'the acknowledged stop resolves only after the boot tore its containers down',
    )
    assert.equal(
      runner.supervisor.isBooting(runId),
      false,
      'the stop resolves only after the boot settled',
    )
    const outcome = await bootOutcome

    assert.equal(
      runner.getTarget(runId),
      undefined,
      'stopRunLab reported stopped:true, yet the in-flight boot registered a running lab target afterwards',
    )
    assert.equal(outcome.ok, false, 'a boot the operator stopped must not resolve a live handle')
    assert.match(String(outcome.ok ? '' : outcome.err), /cancelled by a stop request/)
    assert.equal(docker.live.size, 0, 'no lab container survives an acknowledged stop')
    assert.equal(runner.supervisor.isBooting(runId), false)
    assert.equal(
      runner.fsSentinelMountFor(runId),
      undefined,
      'the cancelled boot drops its launch profile',
    )
  },
)

test(
  'clean twin: an unstopped boot comes up and a later stopRunLab tears it down',
  { timeout: 5_000 },
  async t => {
    const { docker, runner, fsSentinelMount, boot, ctx } = startGatedBoot(
      t,
      'kovo-lab-stop-after-boot-',
    )
    await docker.primaryReached
    docker.releasePrimary()
    const handle = await boot
    assert.equal(runner.getTarget(runId), handle, 'an unstopped boot registers its live target')
    assert.equal(
      runner.fsSentinelMountFor(runId),
      fsSentinelMount,
      'its launch profile keeps the FS sentinel',
    )

    assert.deepEqual(await labRpc.stopRunLab(ctx, { runId }), { stopped: true })
    assert.equal(runner.getTarget(runId), undefined)
    assert.equal(runner.fsSentinelMountFor(runId), undefined)
    assert.equal(docker.live.size, 0)
  },
)

test(
  'a full disk during the cancelled boot teardown still releases the stop waiting on it',
  { timeout: 5_000 },
  async t => {
    const { docker, runner, boot } = startGatedBoot(t, 'kovo-lab-stop-disk-full-')
    const bootRejected = assert.rejects(boot, /ENOSPC/)
    await docker.primaryReached
    // Only the disk is scripted: every run-record write (its atomic rename) fails from here on.
    const disk = t.mock.method(fs, 'renameSync', () => {
      throw new Error('ENOSPC: no space left on device')
    })
    syncBuiltinESMExports()
    try {
      const stopping = Promise.allSettled([runner.stopLabTarget(runId)])
      docker.releasePrimary()
      await bootRejected
      await stopping
      assert.ok(disk.mock.callCount() > 0, 'the teardown hit the full disk')
      assert.equal(runner.supervisor.isBooting(runId), false)
    } finally {
      disk.mock.restore()
      syncBuiltinESMExports()
    }
  },
)
