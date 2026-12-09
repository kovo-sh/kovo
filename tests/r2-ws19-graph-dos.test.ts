/**
 * Subprocess crash isolation, static-snapshot abort propagation, and prototype-pollution ingress
 * regression tests (`WS-19` / Move D: R2-H-23, R2-H-24, R2-C-2).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  extractJsonFieldNames,
  hasPrototypePollutionSegment,
  isUsefulParamName,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import {
  UntrustedComputeAbortedError,
  UntrustedComputePool,
  UntrustedComputeTimeoutError,
  UntrustedComputeWorkerError,
  closeSharedUntrustedComputePool,
} from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { withEnv } from './helpers/with-env.ts'

/**
 * CPU-load-resilient IPC guard (not a wall-clock benchmark): the deterministic PID-reuse assertion pairs
 * with a best-of-N wall-clock backstop, since the minimum of N samples tracks true cost under 10-worker
 * merge-gate contention where a single sample can be preempted for 5-10x its cost.
 */
const TIMING_SAMPLES = 5
/** Backstop on best-of-N warm IPC round-trips; a per-call process respawn is caught by the PID-reuse assertion. */
const WARM_IPC_BACKSTOP_MS = 250

/** Async best-of-{@link TIMING_SAMPLES}; returns the last result and the minimum wall time. */
async function measureAsyncMs<T>(fn: () => Promise<T>): Promise<{ result: T; elapsedMs: number }> {
  let result!: T
  let elapsedMs = Number.POSITIVE_INFINITY
  for (let i = 0; i < TIMING_SAMPLES; i += 1) {
    const start = performance.now()
    result = await fn()
    elapsedMs = Math.min(elapsedMs, performance.now() - start)
  }
  return { result, elapsedMs }
}

describe('R2-H-23: child_process crash isolation', () => {
  test('disposable child_process.fork pool isolates SIGSEGV crashes, strips env, and enforces timeouts', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ws19-proc-'))
    t.after(async () => {
      await closeSharedUntrustedComputePool()
      rmSync(dir, { recursive: true, force: true })
    })

    const workerPath = join(dir, 'crash-test-child.mjs')
    writeFileSync(
      workerPath,
      [
        "process.on('message', msg => {",
        "  if (msg.kind === 'fatal_signal') { process.kill(process.pid, 'SIGKILL'); return }",
        "  if (msg.kind === 'exit_139') { process.exit(139); return }",
        "  if (msg.kind === 'spin') { while (true) {} }",
        "  if (msg.kind === 'env') { process.send({ id: msg.id, ok: true, result: { keys: Object.keys(process.env), secret: process.env.KOVO_WS19_TEST_SECRET ?? null } }); return }",
        "  process.send({ id: msg.id, ok: true, result: { pid: process.pid, echoed: msg.payload } })",
        '})',
      ].join('\n'),
    )

    const secretEnv = withEnv({ KOVO_WS19_TEST_SECRET: 'must-never-leak-to-child' })
    const pool = new UntrustedComputePool({
      isolation: 'process',
      maxConcurrency: 1,
      defaultTimeoutMs: 1_000,
      workerEntry: pathToFileURL(workerPath),
    })
    t.after(() => pool.close())

    try {
      // 1. Env is stripped inside child process
      const envRes = await pool.run<{ keys: string[]; secret: string | null }>('env', {})
      assert.equal(envRes.secret, null)
      assert.equal(envRes.keys.includes('KOVO_WS19_TEST_SECRET'), false)

      // 2. Warm steady-state IPC reuses the pooled child (deterministic PID check) and stays fast (best-of-N backstop)
      const first = await pool.run<{ pid: number; echoed: string }>('echo', 'one')
      assert.notEqual(first.pid, process.pid, 'must execute in a separate child process')
      const { result: second, elapsedMs: ipcMs } = await measureAsyncMs(() => pool.run<{ pid: number; echoed: string }>('echo', 'two'))
      assert.equal(second.pid, first.pid, 'pooled child process must be reused')
      assert.ok(ipcMs < WARM_IPC_BACKSTOP_MS, `warm IPC round-trip took ${ipcMs.toFixed(2)}ms best-of-${TIMING_SAMPLES} (backstop ${WARM_IPC_BACKSTOP_MS}ms)`)

      // 3. Fatal signal / exit-139 kills only the child process; host survives and recycles cleanly
      await assert.rejects(
        () => pool.run('fatal_signal', {}),
        err => err instanceof UntrustedComputeWorkerError && /SIGKILL|exited|disconnected/i.test(err.message),
      )
      const afterCrash = await pool.run<{ pid: number; echoed: string }>('echo', 'recovered')
      assert.equal(afterCrash.echoed, 'recovered')
      assert.notEqual(afterCrash.pid, first.pid, 'crashed child must be replaced with a fresh PID')

      await assert.rejects(
        () => pool.run('exit_139', {}),
        err => err instanceof UntrustedComputeWorkerError && /139|exited|disconnected/i.test(err.message),
      )
      const afterExit139 = await pool.run<{ pid: number; echoed: string }>('echo', 'recovered-139')
      assert.equal(afterExit139.echoed, 'recovered-139')
      assert.notEqual(afterExit139.pid, afterCrash.pid, 'exit-139 child must be replaced with a fresh PID')

      // 4. Hard wall-clock SIGKILL timeout terminates infinite loop cleanly
      await assert.rejects(
        () => pool.run('spin', {}, { timeoutMs: 80 }),
        err => err instanceof UntrustedComputeTimeoutError,
      )
      const afterTimeout = await pool.run<{ echoed: string }>('echo', 'after-timeout')
      assert.equal(afterTimeout.echoed, 'after-timeout')
    } finally {
      secretEnv[Symbol.dispose]()
    }
  })
})

describe('R2-H-24: buildStaticWorkspaceSnapshot abort propagation', () => {
  test('buildStaticWorkspaceSnapshot propagates AbortSignal cleanly', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ws19-snap-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'acme', 'svc'), { recursive: true })
    writeFileSync(
      join(dir, 'acme', 'svc', 'app.js'),
      "const app = express(); app.get('/api/ping', (req, res) => res.send('ok'));\n",
    )

    const aborted = new AbortController()
    aborted.abort()
    assert.throws(
      () => buildStaticWorkspaceSnapshot(dir, { signal: aborted.signal }),
      err => err instanceof UntrustedComputeAbortedError,
    )

    const snap = buildStaticWorkspaceSnapshot(dir, { signal: new AbortController().signal })
    assert.ok(snap.sourceByPath.get('acme/svc/app.js')?.includes('/api/ping'))
  })
})

describe('R2-C-2: Prototype-pollution dotted-path ingress rejected in phase0-recon', () => {
  test('rejects __proto__, constructor, prototype in dotted/bracketed paths across recon extractors', () => {
    const evilNames = [
      '__proto__',
      'constructor',
      'prototype',
      '__proto__.allowLocalLab',
      'a.__proto__.polluted',
      'constructor.prototype.allowLocalLab',
      'user.constructor.prototype.isAdmin',
      'items[__proto__].x',
    ]
    for (const name of evilNames) {
      assert.equal(hasPrototypePollutionSegment(name), true, `expected rejection for ${name}`)
      assert.equal(isUsefulParamName(name), false, `isUsefulParamName must reject ${name}`)
    }
    assert.equal(hasPrototypePollutionSegment('filter.name'), false)
    assert.equal(isUsefulParamName('filter.name'), true)

    const jsonBody = JSON.stringify({
      safeField: 'ok',
      'a.__proto__.polluted': 'bad',
      'constructor.prototype.allowLocalLab': true,
      nested: { 'x.prototype.y': 1, validLeaf: 'yes' },
    })
    const fields = extractJsonFieldNames(jsonBody)
    assert.ok(fields.includes('safeField'))
    assert.ok(fields.includes('validLeaf'))
    for (const f of fields) {
      assert.equal(hasPrototypePollutionSegment(f), false, `extractJsonFieldNames leaked ${f}`)
    }

    assert.equal(({} as Record<string, unknown>).allowLocalLab, undefined)
    assert.equal(({} as Record<string, unknown>).polluted, undefined)
  })
})
