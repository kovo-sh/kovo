/**
 * Workspace release closes the builtin sandbox relay even when the sticky container stop hangs:
 *   (a) in-process: `bridge.close()` with a never-settling lease release still removes the relay socket (the
 *       host-side listener is a live event-loop handle that otherwise pins the process);
 *   (b) real process: `node --test tests/engine-progress-and-fairness.test.ts` (whose shutdown hangs on purpose)
 *       exits on its own shortly after its tests finish.
 */
import { openProvisioned } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { checkPerfBudget } from './helpers/perf-budget.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { NO_FRONTIER_STORE, ZERO_SEAM_METRICS } from './helpers/seam-test-factory.ts'

const TARGET = 'http://app.test'
const transcriptDir = mkdtempSync(join(tmpdir(), 'relay-release-exit-'))
after(() => rmSync(transcriptDir, { recursive: true, force: true }))

function hangingShutdownSeam(isClosing: () => boolean): V9Option7ExecutionSeam {
  const hang = () => (isClosing() ? new Promise<never>(() => {}) : Promise.resolve())
  const shellExec = async () => ({
    exitCode: 0,
    signal: null,
    timedOut: false,
    durationMs: 1,
    stdout: 'ok',
    stderr: '',
    totalBytes: 2,
    truncated: false,
  })
  const seam = {
    hostRuntime: liveHostRuntime,
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    storage: {
      event: () => undefined,
      listEndpoints: () => [],
      run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
    },
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '{}' }),
    allowedOrigins: [TARGET],
    principals: [],
    deadlineMs: 1_700_000_000_000,
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      factLog: new HostFactLog(),
      personas: new Map([['alice', {}]]),
      hostBreaker: { check: () => ({ quarantined: false }) },
      workerShellPool: {
        acquire: async () => ({ session: { close: hang, shellExec }, release: hang }),
      },
    },
    transcript: { directory: transcriptDir, sessionId: 'relay-exit-1' },
    onTurn: () => {},
  }
  return seam as unknown as V9Option7ExecutionSeam
}

test('a hanging container stop never keeps the workspace relay socket open', async () => {
  let closing = false
  const bridge = buildCodingSwarmRuntimeFromSeam(
    hangingShutdownSeam(() => closing),
    { id: 'run-relay-exit' },
  )
  const ws = await openProvisioned(bridge.runtime, 'w1', new AbortController().signal)
  await ws.sandbox.execBash({ command: 'true' }) // opens the sticky lease + its relay listener
  const socket = join(ws.scratchDir, '.kovo-relay.sock')
  assert.ok(existsSync(socket), 'the relay listens while the workspace is leased')
  closing = true
  void bridge.close()
  for (let i = 0; i < 200 && existsSync(socket); i += 1) await new Promise(r => setTimeout(r, 5))
  assert.equal(existsSync(socket), false, 'the relay closed although the container stop hangs')
})

test('engine-progress-and-fairness exits on its own after its tests finish', async () => {
  const started = Date.now()
  // Strip the parent runner's context so the child runs as a standalone `node --test` process.
  const { NODE_TEST_CONTEXT: _parentRunner, ...env } = process.env
  // A leaked handle never exits on its own: kill it at 30 s and report the hang (fail closed, never retried).
  const child = spawnSync(
    process.execPath,
    ['--test', join(import.meta.dirname, 'engine-progress-and-fairness.test.ts')],
    {
      encoding: 'utf8',
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30_000,
      killSignal: 'SIGKILL',
    },
  )
  const out = `${child.stdout}${child.stderr}`
  const [code, signal] = [child.status, child.signal]
  const ms = Date.now() - started
  assert.equal(signal, null, `child hung on a leaked handle after ${ms}ms:\n${out.slice(-2_000)}`)
  assert.equal(code, 0, out.slice(-2_000))
  checkPerfBudget({ file: import.meta.filename, name: 'child-exit', ms, budgetMs: 15_000 })
})
