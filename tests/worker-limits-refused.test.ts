/**
 * An engine that cannot limit containers refuses every scan worker ("NanoCPUs can not be set ..."), so the run stops at
 * once: decided by what the engine reports (`docker info`), never by its error text. Docker only discards memory and
 * pids limits, and a rootless engine without cgroups discards all three, so a container that starts is no proof either.
 * A slow engine stays a per-command failure. Hermetic: a stub engine.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { startOneScanWorker } from '../src/server/app/rpc/scan-worker.ts'
import { classifySwarmRunFailure } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import { childFailureDisposition } from '../src/server/engine/coding-swarm/worker-failure.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../src/server/runtime/sandbox/worker-backend-types.ts'
import {
  classifyWorkerCreateFailure,
  workerSandboxStartupFailureOf,
} from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'

const REFUSED = new Error('The isolated worker failed: exit 1')
const LIMITS_ON = { CpuCfsQuota: true, MemoryLimit: true, PidsLimit: true }
const signal = new AbortController().signal

/** An engine whose image is present and whose `info` prints `info` (null: it never answers). */
function engine(info: object | null, asked: string[] = []): DockerRunner {
  return async (argv, probeSignal) => {
    asked.push(argv[0] ?? '')
    if (argv[0] !== 'info') return '[]'
    if (info !== null) return JSON.stringify(info)
    return new Promise((_, reject) => {
      // Holds the loop open like a hung docker CLI does: an `AbortSignal.timeout` alone lets the process end.
      const hung = setInterval(() => {}, 1_000)
      probeSignal.addEventListener('abort', () => {
        clearInterval(hung)
        reject(probeSignal.reason as Error)
      })
    })
  }
}
const classify = (docker: DockerRunner, timeoutMs = 5_000) =>
  classifyWorkerCreateFailure(REFUSED, 'kovo-worker:v4', docker, signal, timeoutMs)

test('an engine that reports no CPU quota is a typed startup failure that stops the run', async () => {
  const error = await classify(engine({ ...LIMITS_ON, CpuCfsQuota: false }))
  const startup = workerSandboxStartupFailureOf(error)
  assert.equal(startup?.code, 'CONTAINER_LIMITS_UNSUPPORTED')
  assert.match(startup?.message ?? '', /cannot limit: CPU \(--cpus\)\./)
  assert.equal(startup?.cause, REFUSED)
  assert.deepEqual(childFailureDisposition(error), { kind: 'fatal_sandbox' })
  assert.deepEqual(classifySwarmRunFailure([error], { provesRun: 3, confirmed: 1 }), {
    kind: 'sandbox_unavailable',
    code: 'CONTAINER_LIMITS_UNSUPPORTED',
  })
})

test('an engine that has the limits, does not report them, or answers too late leaves the failure as it was', async () => {
  assert.equal(await classify(engine(LIMITS_ON)), REFUSED)
  assert.equal(await classify(engine({ host: { security: {} } })), REFUSED)
  const none = { CpuCfsQuota: false, MemoryLimit: false, PidsLimit: false }
  const unreachable = { ...none, ServerVersion: '' }
  assert.equal(await classify(engine(unreachable)), REFUSED, 'a client without an engine')
  assert.equal(await classify(engine(null), 20), REFUSED)
})

/** A backend that must not be asked, or whose one session behaves as given. */
function backend(shellExec: () => Promise<{ exitCode: number }>, closed: string[] = []) {
  const openSession = async (name: string) => ({
    shellExec,
    close: async () => void closed.push(name),
  })
  return { openSession } as unknown as Pick<WorkerBackend, 'openSession'>
}

test('the scan worker check starts one worker, runs a command in it and always removes it', async () => {
  const closed: string[] = []
  const on = engine(LIMITS_ON)
  const started = await startOneScanWorker(
    backend(async () => ({ exitCode: 0 }), closed),
    on,
    signal,
  )
  assert.deepEqual(started, { kind: 'started' })
  const broken = backend(async () => {
    throw new Error('unable to start unit')
  }, closed)
  const failed = await startOneScanWorker(broken, on, signal)
  assert.deepEqual(failed, { kind: 'failed', detail: 'unable to start unit' })
  assert.deepEqual(closed, ['scan-worker-check', 'scan-worker-check'])
})

test('an engine that would start the worker without its limits is refused before any worker starts', async () => {
  const none = { CpuCfsQuota: false, MemoryLimit: false, PidsLimit: false }
  const never = backend(() => assert.fail('no worker may start without limits'))
  const refused = await startOneScanWorker(never, engine(none), signal)
  assert.ok(refused.kind === 'refused')
  assert.equal(refused.code, 'CONTAINER_LIMITS_UNSUPPORTED')
  assert.match(refused.detail, /CPU \(--cpus\), memory \(--memory\), number of processes/)
})

test('starting a scan on such an engine is refused before the run exists, so no model is called', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-limits-refused-'))
  const { PATH, DOCKER_HOST } = process.env
  t.after(() => {
    process.env.PATH = PATH
    if (DOCKER_HOST === undefined) delete process.env.DOCKER_HOST
    else process.env.DOCKER_HOST = DOCKER_HOST
    rmSync(dir, { recursive: true, force: true })
  })
  const info = JSON.stringify({ ...LIMITS_ON, CpuCfsQuota: false, SecurityOptions: [] })
  writeFileSync(join(dir, 'docker'), `#!/bin/sh\nprintf '%s' '${info}'\n`)
  chmodSync(join(dir, 'docker'), 0o755)
  process.env.PATH = dir
  process.env.DOCKER_HOST = 'unix:///run/kovo-test/docker.sock'
  const { createActionContext } = await import('../src/server/app/action-context.ts')
  const { runsRpc } = await import('../src/server/app/rpc/runs.ts')
  const { Store } = await import('../src/server/store.ts')
  const { seedEnabledModelProfile } = await import('./helpers/seed-model-profile.ts')
  const store = new Store(join(dir, 'data'))
  t.after(() => store.close())
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  t.after(() => delete process.env.KOVO_ALLOW_LOCAL_MODEL)
  await seedEnabledModelProfile(store)
  store.createRun = () => assert.fail('no run may be created')
  const input = {} as Parameters<typeof runsRpc.createRun>[1]
  await assert.rejects(
    runsRpc.createRun(createActionContext({ store: () => store }), input),
    /CONTAINER_LIMITS_UNSUPPORTED/,
  )
})
