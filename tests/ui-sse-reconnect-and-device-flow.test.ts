import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import ts from 'typescript'
import {
  classifyDeviceFlowPoll,
  classifyDeviceFlowPollFailure,
} from '../src/components/github/device-flow-poll.ts'
import type { DeviceFlowPollResult } from '../src/components/github/device-flow-poll.ts'
import {
  backoffDelayMs,
  createReconnectScheduler,
  DEVICE_FLOW_POLL_BACKOFF,
  SSE_RECONNECT_BACKOFF,
} from '../src/components/retry-backoff.ts'
import type { TimerPort } from '../src/components/retry-backoff.ts'
import {
  isPatchInFlight,
  patchInFlightRunCount,
  runExclusivePatch,
} from '../src/components/run/patch-inflight.ts'
import { isNonTerminalRunStatus } from '../src/shared/run-status.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

/** Manual clock: handles are real (never-firing) Node timers so no casts are needed; `fire()` runs and clears them. */
function fakeTimers(): TimerPort & {
  pending: Map<ReturnType<typeof setTimeout>, () => void>
  fire(): void
} {
  const pending = new Map<ReturnType<typeof setTimeout>, () => void>()
  return {
    pending,
    setTimeout(fn) {
      const handle = setTimeout(() => undefined, 2 ** 30)
      handle.unref()
      pending.set(handle, fn)
      return handle
    },
    clearTimeout(handle) {
      clearTimeout(handle)
      pending.delete(handle)
    },
    fire() {
      const entries = [...pending.entries()]
      pending.clear()
      for (const [handle, fn] of entries) {
        clearTimeout(handle)
        fn()
      }
    },
  }
}

test('backoff doubles from baseMs and stays capped at maxMs', () => {
  const delays = Array.from({ length: 8 }, (_, i) => backoffDelayMs(i, SSE_RECONNECT_BACKOFF))
  assert.deepEqual(delays, [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000])
  assert.equal(backoffDelayMs(10_000, DEVICE_FLOW_POLL_BACKOFF), DEVICE_FLOW_POLL_BACKOFF.maxMs)
  assert.equal(backoffDelayMs(-3, DEVICE_FLOW_POLL_BACKOFF), DEVICE_FLOW_POLL_BACKOFF.baseMs)
})

test('SSE reconnect: a CLOSED stream reopens from the last cursor with backoff, never stuck', () => {
  const timers = fakeTimers()
  const opened: number[] = []
  let lastId = 41
  const reconnect = createReconnectScheduler({
    policy: SSE_RECONNECT_BACKOFF,
    timers,
    onReconnect: () => opened.push(lastId),
  })
  // 502 during kill-switch: browser reports CLOSED; repeated onerror while armed schedules only once.
  assert.equal(reconnect.schedule(), 1_000)
  assert.equal(reconnect.schedule(), null)
  assert.equal(timers.pending.size, 1)
  timers.fire()
  assert.deepEqual(opened, [41])
  // The fresh source also fails: next delay doubles.
  lastId = 57
  assert.equal(reconnect.schedule(), 2_000)
  timers.fire()
  assert.deepEqual(opened, [41, 57])
  // onopen resets the ladder so the next outage starts at baseMs again.
  reconnect.reset()
  assert.equal(reconnect.schedule(), 1_000)
  // Unmount: pending timer cleared and no further reconnects.
  reconnect.dispose()
  assert.equal(timers.pending.size, 0)
  assert.equal(reconnect.schedule(), null)
  assert.deepEqual(opened, [41, 57])
})

test('patch in-flight set is shared across views and drained on settle or failure', async () => {
  let release!: () => void
  const gate = new Promise<void>(r => {
    release = r
  })
  let calls = 0
  // Report view starts the patch...
  const first = runExclusivePatch('run-a', 'f-1', async () => {
    calls += 1
    await gate
  })
  assert.equal(isPatchInFlight('run-a', 'f-1'), true)
  // ...operator navigates to the inspector, which sees the same in-flight state and cannot double-submit.
  assert.equal(
    await runExclusivePatch('run-a', 'f-1', async () => {
      calls += 1
    }),
    false,
  )
  assert.equal(isPatchInFlight('run-a', 'f-2'), false)
  assert.equal(isPatchInFlight('run-b', 'f-1'), false)
  release()
  assert.equal(await first, true)
  assert.equal(calls, 1)
  assert.equal(isPatchInFlight('run-a', 'f-1'), false)
  await assert.rejects(
    runExclusivePatch('run-a', 'f-3', async () => {
      throw new Error('boom')
    }),
    /boom/,
  )
  assert.equal(isPatchInFlight('run-a', 'f-3'), false)
  assert.equal(patchInFlightRunCount(), 0)
})

test('device flow: only expired/denied end the flow; error and thrown polls retry', () => {
  const cases: Array<[DeviceFlowPollResult, string]> = [
    [{ status: 'pending', intervalSec: 5 }, 'wait'],
    [{ status: 'slow_down', intervalSec: 10 }, 'wait'],
    [{ status: 'error', error: 'GitHub token polling failed (503): unavailable' }, 'retry'],
    [{ status: 'error', error: 'GitHub token polling failed (429): rate limited' }, 'retry'],
    [{ status: 'expired', error: 'GitHub device code expired. Start sign-in again.' }, 'terminal'],
    [{ status: 'denied', error: 'GitHub authorization was denied.' }, 'terminal'],
  ]
  for (const [res, kind] of cases) assert.equal(classifyDeviceFlowPoll(res).kind, kind, res.status)
  const slow = classifyDeviceFlowPoll({ status: 'slow_down', intervalSec: 10 })
  assert.deepEqual(slow, { kind: 'wait', intervalSec: 10, slowDown: true })
  assert.deepEqual(classifyDeviceFlowPollFailure(new TypeError('Failed to fetch')), {
    kind: 'retry',
    message: 'Failed to fetch',
  })
  assert.equal(classifyDeviceFlowPollFailure('nope').kind, 'retry')
})

test('update pill treats every non-terminal run (queued, waiting, paused) as an active scan', () => {
  const rel = 'src/components/shell/UpdateAvailablePill.tsx'
  const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
  const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TSX)
  const fn = sf.statements.find(
    s => ts.isFunctionDeclaration(s) && s.name?.text === 'hasActiveScan',
  )
  assert.ok(fn, 'hasActiveScan must stay exported from UpdateAvailablePill.tsx')
  const js = ts.transpileModule(src.slice(fn.getStart(sf), fn.getEnd()).replace(/^export\s+/, ''), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const hasActiveScan = new Function('isNonTerminalRunStatus', `${js}\nreturn hasActiveScan`)(
    isNonTerminalRunStatus,
  ) as (runs: ReadonlyArray<{ status: string } | null | undefined>) => boolean
  for (const status of ['running', 'queued', 'waiting', 'paused', 'budget_paused']) {
    assert.equal(hasActiveScan([null, { status }]), true, status)
  }
  assert.equal(
    hasActiveScan([{ status: 'complete' }, { status: 'failed' }, { status: 'stopped' }, undefined]),
    false,
  )
})
