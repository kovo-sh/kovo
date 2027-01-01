/**
 * Rung-1 (<5s, `$0`, simulated time): the modules beside `live-turn-driver.ts`, each imported directly so
 * `scripts/mutate-fp-guards.mts` maps them to a suite, and the driver path that still exports their public symbols.
 */
import assert from 'node:assert/strict'
import { existsSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  resolveCassetteOrigins,
  toCircuitFailureKind,
  waitSingleProfileRetry,
} from '../src/server/engine/live-turn-attempt-support.ts'
import * as driverDeps from '../src/server/engine/live-turn-driver-deps.ts'
import * as driver from '../src/server/engine/live-turn-driver.ts'
import * as toolSurface from '../src/server/engine/live-turn-tool-surface.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const HORIZON_MS = 60_000

async function rig(t: TestContext) {
  const dir = storeScratchDir('kovo-turn-driver-split-')
  const storage = openPrimedStore(dir)
  const { runId } = await setupApprovedRun(storage)
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const events: { readonly type: string; readonly data: Record<string, unknown> }[] = []
  const persistEvent = storage.event.bind(storage)
  storage.event = (id, type, message, data) => {
    events.push({ type, data: data as Record<string, unknown> })
    return persistEvent(id, type, message, data)
  }
  const runtime = createSimRuntime(1)
  const stop = new AbortController()
  const deps: driverDeps.V9TurnDriverDeps = {
    ...{ runtime, storage, signal: stop.signal, run: storage.run(runId), pool: [], secrets: [] },
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + HORIZON_MS, maxDurationMs: HORIZON_MS },
      ...{ signal: stop.signal, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  }
  const req: Option7TurnRequest = {
    asset: { assetId: 'asset' } as never,
    ...{ branchId: 'main', turn: 1, toolNames: ['bash'], messages: [] },
  }
  return { deps, req, runtime, events, stop }
}

test('the driver path exports the same public symbols', () => {
  const { bumpTraceCounter: _bump, ...publicDeps } = driverDeps
  const { noteToolSurface: _note, ...publicTools } = toolSurface
  for (const [name, value] of Object.entries({ ...publicDeps, ...publicTools }))
    assert.equal((driver as Record<string, unknown>)[name], value, name)
})

test('a turn is offered only the schemas it names, in declared order', () => {
  const names = toolSurface.OPTION7_PI_TOOLS.map(t => t.name)
  assert.deepEqual(
    toolSurface.option7ActiveTools([...names].reverse()).map(t => t.name),
    names,
  )
  assert.deepEqual(
    toolSurface.option7ActiveTools(['bash', 'retired']).map(t => t.name),
    ['bash'],
  )
  const asset = { assetId: 'asset' } as never
  assert.equal(toolSurface.isOneShotPlannerRequest({ asset, toolNames: [] }), true)
  assert.equal(toolSurface.isOneShotPlannerRequest({ asset, toolNames: ['bash'] }), false)
})

test('a tool surface counts Coordinator turns and undeclared names, and nothing for a worker turn', async t => {
  const { deps, events } = await rig(t)
  toolSurface.noteToolSurface(deps, ['bash'])
  assert.equal(deps.metrics.traceCounters, undefined)
  toolSurface.noteToolSurface(deps, ['bash', 'spawn_worker', 'retired'])
  assert.deepEqual(deps.metrics.traceCounters, {
    [toolSurface.COORDINATOR_TURN_COUNTER]: 1,
    [toolSurface.UNDECLARED_TOOL_DROPPED_COUNTER]: 1,
  })
  assert.deepEqual(events.at(-1)?.data.dropped, ['retired'])
})

test('a trace counter persists power-of-two milestones, a truncation every time', async t => {
  const { deps, events } = await rig(t)
  const bump = (key: string): void => {
    events.length = 0
    for (let i = 0; i < 5; i += 1) driverDeps.bumpTraceCounter(deps, key)
  }
  bump(driverDeps.CASSETTE_RECORD_DROPPED_COUNTER)
  assert.deepEqual(
    events.map(e => [e.type, e.data.count]),
    [1, 2, 4].map(count => ['v9.turn.trace_counter', count]),
  )
  bump(driverDeps.ASSISTANT_OUTPUT_TRUNCATED_COUNTER)
  assert.deepEqual(
    events.map(e => e.data.count),
    [1, 2, 3, 4, 5],
  )
})

test('a stall reads as a stall timeout, an untyped failure as other, any other kind as itself', () => {
  const failure = (kind: 'stall' | 'context_overflow') =>
    new ProviderFailureError('scripted', { kind, emitted: false, retryable: true, hard: false })
  assert.equal(toCircuitFailureKind(null), 'other')
  assert.equal(toCircuitFailureKind(failure('stall')), 'stall_timeout')
  assert.equal(toCircuitFailureKind(failure('context_overflow')), 'context_overflow')
})

test('a lone profile waits out Retry-After, never past the horizon, and an abort ends the wait', async t => {
  const { deps, req, runtime, events, stop } = await rig(t)
  await runtime.run(async () => {
    const wait = async (retryAfterMs: number | null) => {
      const from = runtime.monotonicNow()
      const waitedMs = await waitSingleProfileRetry(
        deps,
        req,
        'p',
        'stall_timeout',
        retryAfterMs,
        1,
      )
      return { waitedMs, elapsedMs: runtime.monotonicNow() - from }
    }
    const unhinted = await wait(null)
    assert.ok(unhinted.waitedMs > 0)
    assert.equal(unhinted.elapsedMs, unhinted.waitedMs)
    assert.equal(events.length, 0, 'only an honored Retry-After is an event')

    const hinted = await wait(5_000)
    assert.ok(hinted.waitedMs >= 5_000, `waited ${hinted.waitedMs}ms`)
    assert.equal(hinted.elapsedMs, hinted.waitedMs)
    assert.equal(events.at(-1)?.type, 'v9.option7.provider_retry_after')
    assert.equal(events.at(-1)?.data.waitMs, hinted.waitedMs)

    stop.abort()
    assert.equal((await wait(5_000)).elapsedMs, 0)
  })
})

test('a wait is clamped to the run horizon', async t => {
  const { deps, req, runtime } = await rig(t)
  await runtime.run(async () => {
    await runtime.sleep(HORIZON_MS - 1_000, deps.signal)
    const waitedMs = await waitSingleProfileRetry(deps, req, 'p', 'stall_timeout', 5_000, 1)
    assert.equal(waitedMs, 1_000)
    assert.equal(await waitSingleProfileRetry(deps, req, 'p', 'stall_timeout', 5_000, 2), 0)
  })
})

test('a cassette may name the seed origin, then the approved candidates, each once', async t => {
  const { deps } = await rig(t)
  const seed = 'http://127.0.0.1:9'
  assert.deepEqual(
    deps.storage.project(deps.run.projectId).seeds.map(s => new URL(s).origin),
    [seed],
  )
  const [scanned] = deps.run.candidates
  assert.ok(scanned)
  const candidates = [
    { ...scanned, id: 'b', origin: 'https://B.test' },
    { ...scanned, id: 'a', origin: 'https://a.test' },
    { ...scanned, id: 'seed', origin: seed },
    { ...scanned, id: 'bad', origin: 'not a url' },
  ]
  const origins = (approved: string[]): string[] =>
    resolveCassetteOrigins({ ...deps, run: { ...deps.run, approved, candidates } })
  assert.deepEqual(origins(['b', 'seed']), [seed, 'https://b.test'])
  assert.deepEqual(origins([]), [seed, 'https://b.test', 'https://a.test'])
})

test('a driver records no cassette when the seed origins of its project cannot be read', async t => {
  const { deps } = await rig(t)
  const dir = storeScratchDir('kovo-cassette-origins-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const record = (name: string, projectId: string): string => {
    const path = join(dir, name)
    using _env = withEnv({ KOVO_LLM_CASSETTE_RECORD: path, KOVO_LLM_CASSETTE_PLAYBACK: undefined })
    driver.createV9TurnDriver({ ...deps, run: { ...deps.run, projectId } })
    return path
  }
  assert.ok(existsSync(record('known.jsonl', deps.run.projectId)))
  assert.throws(() => record('gone.jsonl', 'no-such-project'), /Project not found/)
  assert.equal(existsSync(join(dir, 'gone.jsonl')), false)
})
