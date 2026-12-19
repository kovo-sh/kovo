/**
 * VS fix 6 — entrypoint lifecycle parity (Rung 1, < 5s):
 *
 *   - an in-process cell's `dispose()` releases the run's host-held state exactly like `Execution`'s `RunActor`
 *     (broker jars + custody, OOB unsubscribe, warm pool, the native `RunScope` + its deferred cleanups);
 *   - a local-lab cell's canary listener lease honors `KOVO_CANARY_PORT` instead of forcing `127.0.0.1:0`;
 *   - `Execution.start()` awaits the local-lab OOB listener bind before the first wake, and a failed bind
 *     rejects without ever starting the scheduler (fail closed);
 *   - `scripts/cli.ts` defaults `--local-lab` scans to Tier 3 (real process) and `--persona` scans to Tier 2;
 *   - `buildV9Grant` admits an explicit non-default target port through `allowedPorts`.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { createServer, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { createInProcessExecutionSeam } from '../src/server/app/in-process-execution-seam.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { Execution } from '../src/server/execution.ts'
import { deferRunCleanup } from '../src/server/run-disposers.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { Run } from '../src/server/store.ts'
import { Store } from '../src/server/store.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { cliDefaultCapabilityTier } from '../scripts/cli.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'

const INERT_PROFILE = {
  name: 'VS6-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-vs6-inert',
  protocol: 'responses' as const,
  key: `sk-vs6-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

async function freePort(): Promise<number> {
  const s = createServer()
  await new Promise<void>(r => s.listen(0, '127.0.0.1', r))
  const port = (s.address() as { port: number }).port
  await new Promise<void>(r => s.close(() => r()))
  return port
}

/** Run `fn` with `KOVO_CANARY_PORT` set, restoring the prior value afterwards. */
async function withCanaryPort<T>(port: number, fn: () => Promise<T>): Promise<T> {
  const prior = process.env.KOVO_CANARY_PORT
  process.env.KOVO_CANARY_PORT = String(port)
  try {
    return await fn()
  } finally {
    if (prior === undefined) delete process.env.KOVO_CANARY_PORT
    else process.env.KOVO_CANARY_PORT = prior
  }
}

describe('in-process cell: full host-state teardown + env-honoring canary lease', () => {
  it('dispose releases broker / OOB / warm pool / native run scope and the env-bound listener', async () => {
    const dir = tempDir('vs6-cell-')
    const storage = openPrimedStore(dir)
    await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
    const runtime = getAppRuntime({
      dataDir: dir,
      store: storage,
      maintenance: false,
      autoStartMaintenance: false,
    })
    const canary = runtime.canaryBroker
    const broker = new RequestBroker({ storage, canaryBroker: canary })
    const brokerDisposed: string[] = []
    const unsubscribed: string[] = []
    const evicted: string[] = []
    const disposeRun = broker.disposeRun.bind(broker)
    broker.disposeRun = (id: string) => (brokerDisposed.push(id), disposeRun(id))
    const unsubscribeRun = canary.unsubscribeRun.bind(canary)
    canary.unsubscribeRun = (id: string) => (unsubscribed.push(id), unsubscribeRun(id))
    const backend = {
      evictRunWarmPool: async (id: string) => void evicted.push(id),
    } as unknown as WorkerBackend
    const port = await freePort()
    try {
      await withCanaryPort(port, async () => {
        const cell = await createInProcessExecutionSeam({
          storage,
          repo: { kind: 'blackbox' },
          services: {
            broker,
            personaAuth: new PersonaAuthManager(),
            canaryBroker: canary,
            backend,
          },
          target: 'http://127.0.0.1:9',
          environment: 'local-lab',
          capabilityTier: 3,
          goal: 'vs-fix-6 teardown probe',
          personas: [],
          budgetUsd: 1,
          maxDurationMs: 30_000,
          signal: new AbortController().signal,
        })
        const info = canary.listenerInfo()
        assert.equal(info.running, true, 'local-lab cell leased a listener')
        assert.equal(
          info.port,
          port,
          'the lease honors KOVO_CANARY_PORT (never a forced 127.0.0.1:0)',
        )
        assert.equal(info.host, '127.0.0.1')
        const runId = cell.run.id
        let nativeScopeDrained = 0
        deferRunCleanup(runId, 'vs6-probe', () => void (nativeScopeDrained += 1))
        await cell.dispose()
        await cell.dispose() // idempotent
        assert.deepEqual(brokerDisposed, [runId], 'broker per-run state purged once')
        assert.deepEqual(unsubscribed, [runId], 'OOB canary subscription released')
        assert.deepEqual(evicted, [runId], 'sandbox warm pool (runsnap staging) evicted')
        assert.equal(
          nativeScopeDrained,
          1,
          'the run native RunScope is disposed, not only the graph child scope',
        )
        const counters = cell.counters()
        assert.equal(counters['seam.in_process.host_state_released'], 5)
        assert.equal(counters['seam.in_process.host_state_errors'], undefined)
        assert.equal(
          canary.listenerInfo().running,
          false,
          'the seam-owned lease stopped its listener',
        )
      })
    } finally {
      await runtime.dispose()
      storage.close()
    }
  })
})

describe('Execution.start(): awaited local-lab canary listener before the first wake', () => {
  it('binds (env-honoring) before any wake fires', async () => {
    const dir = tempDir('vs6-exec-')
    const storage = openPrimedStore(dir)
    const port = await freePort()
    const execution = new Execution(storage, { deterministicOnly: true })
    const canary = (execution as unknown as { canaryBroker: Execution['canaryBroker'] })
      .canaryBroker
    const wakes: boolean[] = []
    execution.wake = () => void wakes.push(canary.listenerInfo().running)
    try {
      await withCanaryPort(port, () => execution.start())
      assert.equal(canary.listenerInfo().port, port, 'the start bind honors KOVO_CANARY_PORT')
      await new Promise(r => setImmediate(r))
      assert.ok(wakes.length > 0, 'the scheduler woke once the bind settled')
      assert.ok(wakes.every(Boolean), 'no wake ran before the OOB listener was bound')
    } finally {
      await execution.stop()
      storage.close()
    }
  })

  it('a failed local-lab bind rejects and never starts the scheduler', async () => {
    const dir = tempDir('vs6-exec-fail-')
    const storage = openPrimedStore(dir)
    const blocker: Server = createServer()
    await new Promise<void>(r => blocker.listen(0, '127.0.0.1', r))
    const port = (blocker.address() as { port: number }).port
    const execution = new Execution(storage, { deterministicOnly: true })
    let wakes = 0
    execution.wake = () => void (wakes += 1)
    try {
      await withCanaryPort(port, () =>
        assert.rejects(execution.start(), /local-lab OOB canary listener failed to bind/),
      )
      await new Promise(r => setImmediate(r))
      assert.equal(wakes, 0, 'fail closed: no wake without a reachable OOB collector')
    } finally {
      await execution.stop()
      await new Promise<void>(r => blocker.close(() => r()))
      storage.close()
    }
  })
})

describe('CLI capability-tier defaults + explicit target ports', () => {
  it('omitted --tier: local-lab 3, persona 2, public 1, source-only 0; explicit --tier wins', () => {
    const base = { tier: undefined, localLab: false, personas: [] as string[] }
    assert.equal(cliDefaultCapabilityTier({ ...base, localLab: true }, true), 3)
    assert.equal(cliDefaultCapabilityTier({ ...base, personas: ['p.json'] }, true), 2)
    assert.equal(cliDefaultCapabilityTier(base, true), 1)
    assert.equal(cliDefaultCapabilityTier(base, false), 0)
    assert.equal(cliDefaultCapabilityTier({ ...base, localLab: true, tier: 1 }, true), 1)
  })

  it('scripts/cli.ts --local-lab (real process) approves the run at Tier 3', async () => {
    const out = join(tempDir('vs6-cli-'), 'out')
    // A live loopback target: the `$0` target-health preflight fails a run whose every origin is Phase-0 dead.
    const target = createHttpServer((_req, res) =>
      res.writeHead(200, { 'content-type': 'text/html' }).end('<p>ok</p>'),
    )
    await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
    const { port } = target.address() as { port: number }
    const args = [
      '--disable-proto=delete',
      '--enable-experimental-regexp-engine-on-excessive-backtracks',
      '--regexp-backtracks-before-fallback=10000',
      'scripts/cli.ts',
      '--local-lab',
      '--origin',
      `http://127.0.0.1:${port}`,
      '--no-llm',
      '--timeout-sec',
      '5',
      '--output-dir',
      out,
    ]
    const child = spawn(process.execPath, args, {
      env: { ...process.env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString()))
    const code = await new Promise<number | null>(r => child.on('close', r))
    target.closeAllConnections()
    await new Promise<void>(r => target.close(() => r()))
    assert.equal(code, 0, stderr)
    const { runId } = JSON.parse(stdout.trim().split('\n').at(-1)!) as { runId: string }
    const storage = new Store(join(out, 'data'))
    try {
      assert.equal(
        storage.run(runId).capabilityTier,
        3,
        'local-lab defaults to Tier 3 (lab state changes)',
      )
    } finally {
      storage.close()
    }
  })

  it('buildV9Grant admits an explicit non-443 target port and omits allowedPorts for default ports', () => {
    const grantFor = (origins: readonly string[]) => {
      const run = {
        id: 'vs6-run',
        projectId: 'vs6-project',
        capabilityTier: 2,
        candidates: origins.map((origin, i) => ({ id: `a${i}`, origin })),
        approved: origins.map((_, i) => `a${i}`),
        maxRpsPerOrigin: 5,
        scopeRevision: 1,
        approvalPolicy: 'auto_review',
      } as unknown as Run
      const host = {
        storage: {
          project: () => ({ environment: 'public', tenantId: 't' }),
          scopePolicy: () => undefined,
          approvalLeaseAuthorizer: () => () => false,
        },
        canaryBroker: {},
        signal: new AbortController().signal,
        permitted: () => true,
      } as unknown as LiveRunGraph
      return buildV9Grant(host, run, 'asg', new Map(), [])
    }
    assert.deepEqual(
      grantFor(['https://app.example.test:8443', 'https://api.example.test']).allowedPorts,
      [443, 8443],
    )
    assert.equal(grantFor(['https://app.example.test']).allowedPorts, undefined)
  })
})
