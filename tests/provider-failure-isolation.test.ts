/**
 * Provider failure isolation on the production seam path (`createV9TurnDriver` -> `createSeamLlmPort` ->
 * `coding-swarm-coordinator`), over real loopback HTTP providers (< 5s, no Docker / live LLM):
 *   - a pool-exhausted 429 -> 529 surfaces as a typed `ProviderFailureError` (status of the last hop), never an untyped
 *     `Error`, so per-worker outage isolation fires (`llm.failure.isolated`) instead of failing every lane on prose;
 *   - a Coordinator over three workers retires only the one whose provider is exhausted; a 400 still fails closed;
 *   - streamed provider error frames classify from their structured `error.code` / `error.type`;
 *   - upstream run cancellation (`cfg.signal`, the seam's run signal) aborts every lane, pre-aborted or mid-run;
 *   - the unused per-run `RetryGovernor` is gone from `retry-backoff.ts`.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderFailureError,
  structuredFrameFailure,
} from '../src/server/runtime/llm/provider-core-errors.ts'
import { classifyProviderFailure } from '../src/server/runtime/llm/provider.ts'
import * as retryBackoff from '../src/server/runtime/llm/retry-backoff.ts'
import { withEnv } from './helpers/with-env.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-provider-failure-isolation-'))
// Loopback plaintext providers are a local-lab model endpoint (the egress gate refuses them otherwise).
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

const TARGET = 'http://app.test'
/** Bounded run horizon: a stalled engine loop aborts in seconds instead of hanging the file-level timeout. */
const RUN_DEADLINE_MS = 20_000
const boundedRun = (signal?: AbortSignal) => {
  const deadline = AbortSignal.timeout(RUN_DEADLINE_MS)
  return { signal: signal ? AbortSignal.any([signal, deadline]) : deadline }
}

/** Run with `slots` operator-pinned worker slots (1 = one Solo-Lead worker that settles on a text-only reply). */
const withSlots = <T>(slots: number, run: () => Promise<T>): Promise<T> =>
  withEnv({ KOVO_WORKER_CONCURRENCY: String(slots) }, run)

/** A provider that answers every request with `status` (JSON error body, no Retry-After). */
async function failingProvider(
  status: number,
): Promise<{ baseUrl: string; calls: () => number; close: () => Promise<void> }> {
  let calls = 0
  const server: Server = createServer((req, res) => {
    calls += 1
    req.resume()
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: { message: `upstream ${status}` } }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    calls: () => calls,
    close: async () => {
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

function profile(id: string, endpoint: string, priority: number): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint,
    model: `${id}-model`,
    protocol: 'responses',
    key: `sk-${id}-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

/** The production seam port over a real `createV9TurnDriver` serving `pool`. */
function seamPort(runId: string, pool: readonly ResolvedModelProfile[]): SwarmLlmPort {
  const driver = createV9TurnDriver({
    storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
    signal: new AbortController().signal,
    run: {
      id: runId,
      projectId: 'project-isolation',
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    // Inside the 30s rate-limit cooldown even after stall credits: a cooled sibling is never waited on.
    horizon: testRunHorizon(Date.now() + 20_000),
    turnTimeouts: { firstEventTimeoutMs: 1_000, idleTimeoutMs: 1_000, totalTimeoutMs: 2_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  const llm = { turnDriver: driver, model: 'seam-model', contextWindow: 128_000 }
  return createSeamLlmPort(llm, [TARGET], () => undefined)
}

const done = (): SwarmLlmResponse => ({
  text: 'done',
  toolCalls: [],
  finishReason: 'stop',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  model: 'mock',
})

/** Swarm runtime (three repo areas) around `llm`. */
function swarmRuntime(llm: SwarmLlmPort) {
  const counters = new Map<string, number>()
  let sends = 0
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'anonymous', authenticated: false, tenant: null, role: null },
    ],
    broker: {
      send: async () => ({
        status: 200,
        headers: { 'x-kovo-exchange-id': `ex-${++sends}` },
        body: '{}',
      }),
      factLogCount: () => sends,
    },
    kernel: testKernelPort({
      prove: async i => ({
        confirmed: false,
        oracle: i.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: {
      rootDir: '/repo',
      readSlice: async () => '',
      listFiles: async () => ['svc/api/a.ts', 'svc/web/b.ts', 'svc/jobs/c.ts'],
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const c = (k: string) => counters.get(`coding_swarm.${k}`)
  return { rt, c }
}

describe('production seam path isolates pool-exhausted provider outages', () => {
  test('a 429 -> 529 pool exhaustion throws a typed ProviderFailureError and the engine isolates each worker', async () => {
    const rateLimited = await failingProvider(429)
    const overloaded = await failingProvider(529)
    const runId = `run-isolation-${randomUUID()}`
    try {
      const pool = [
        profile('rl-fixture', rateLimited.baseUrl, 400),
        profile('ov-fixture', overloaded.baseUrl, 300),
      ]
      const port = seamPort(runId, pool)
      const err = await port.complete({ messages: [{ role: 'user', content: 'Go.' }] }).then(
        () => null,
        (e: unknown) => e,
      )
      assert.ok(err instanceof ProviderFailureError, `typed failure, got ${String(err)}`)
      assert.equal(err.status, 529, 'status of the last pool hop')
      assert.equal(err.kind, 'server')
      assert.ok(
        rateLimited.calls() >= 1 && overloaded.calls() >= 1,
        'both pool profiles were walked',
      )

      // The Universal Root Agent hits the same total outage on Turn 0: the run fails closed with the typed error.
      const f = swarmRuntime(port)
      await assert.rejects(
        withSlots(1, () =>
          codingSwarmEngine.run(f.rt, { target: TARGET, budgetUsd: 1, ...boundedRun() }),
        ),
        (e: unknown) =>
          e instanceof AggregateError &&
          e.errors.length === 1 &&
          e.errors[0] instanceof ProviderFailureError &&
          e.errors[0].status === 529,
      )
      assert.equal(f.c('stop.root_failed'), 1)
      assert.equal(f.c('llm.failure.isolated'), undefined, 'the Root is never isolated')
    } finally {
      runAllRunDisposers(runId)
      await rateLimited.close()
      await overloaded.close()
    }
  })

  test('one worker hitting a typed pool-exhausted 429 is retired alone; a 400 still fails closed', async () => {
    const AREAS = ['svc/api', 'svc/web', 'svc/jobs']
    const call = (name: string, args: unknown, i: number) => ({
      id: `c${i}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })
    // A scripted Root spawns one `verify` sub-worker per area, waits until every child settled, then finishes
    // (finish_scan repeats: the first call on `proves_run === 0` gets one raw-fact reflection).
    const byArea = (status: number): SwarmLlmPort => {
      let settled = 0
      return {
        model: 'mock',
        calls: () => 0,
        spendUsd: () => 0,
        async complete(r) {
          const id = r.conversation?.id ?? ''
          if (id === 'coordinator') {
            const tools =
              r.conversation?.turn === 0
                ? AREAS.map((area, i) =>
                    call('spawn_worker', { mode: 'verify', area, brief: 'reads' }, i),
                  )
                : settled < AREAS.length
                  ? [call('wait_for_workers', { waitSec: 0.05 }, 0)]
                  : [call('finish_scan', { disposition: 'inconclusive', summary: 'done' }, 0)]
            return { ...done(), text: '', toolCalls: tools, finishReason: 'tool_calls' }
          }
          settled += 1
          if (r.messages.some(m => m.content?.includes(', area svc/web]'))) {
            throw new ProviderFailureError(`HTTP ${status}`, { kind: 'rate_limited', status })
          }
          return done()
        },
      }
    }
    const degraded = swarmRuntime(byArea(429))
    await withSlots(4, () =>
      codingSwarmEngine.run(degraded.rt, { target: TARGET, budgetUsd: 1, ...boundedRun() }),
    )
    assert.equal(degraded.c('worker.started'), 3, 'one Root-spawned sub-worker per area')
    assert.equal(degraded.c('llm.failure.isolated'), 1)
    assert.equal(degraded.c('worker.failed_isolated.http_429'), 1)
    assert.equal(degraded.c('worker.stop.failed_isolated'), 1)
    // Siblings settle normally and the run finishes (degraded, never failed closed).
    assert.equal(degraded.c('stop.finished'), 1)
    assert.equal(degraded.c('stop.worker_failed'), undefined)

    const rejected = swarmRuntime(byArea(400))
    await assert.rejects(
      withSlots(4, () =>
        codingSwarmEngine.run(rejected.rt, { target: TARGET, budgetUsd: 1, ...boundedRun() }),
      ),
      AggregateError,
    )
    assert.equal(rejected.c('stop.worker_failed'), 1)
    assert.equal(
      rejected.c('llm.failure.isolated'),
      undefined,
      'a request-level 400 is never isolated',
    )
  })

  test('streamed error frames classify from structured code/type, never message prose', () => {
    const overloaded = {
      type: 'error',
      error: { type: 'overloaded_error', message: 'busy right now' },
    }
    assert.deepEqual(structuredFrameFailure(overloaded).status, 529)
    assert.equal(
      classifyProviderFailure('busy right now', structuredFrameFailure(overloaded))?.kind,
      'server',
    )
    const failed = {
      type: 'response.failed',
      response: { error: { code: 'rate_limit_exceeded', message: 'slow down please' } },
    }
    const typed = classifyProviderFailure('slow down please', structuredFrameFailure(failed))
    assert.equal(typed?.kind, 'rate_limited')
    assert.equal(typed?.status, 429)
    assert.deepEqual(structuredFrameFailure({ type: 'error', error: { message: 'x' } }), {})
  })
})

describe('upstream run cancellation reaches every lane', () => {
  test('a pre-aborted run signal stops the engine before any LLM turn; a settled run detaches its listener', async () => {
    let calls = 0
    const f = swarmRuntime({
      model: 'mock',
      calls: () => calls,
      spendUsd: () => 0,
      complete: async () => {
        calls += 1
        return done()
      },
    })
    const upstream = new AbortController()
    upstream.abort(new Error('operator stop'))
    await withSlots(1, () =>
      codingSwarmEngine.run(f.rt, { target: TARGET, budgetUsd: 1, ...boundedRun(upstream.signal) }),
    )
    assert.equal(calls, 0)
    assert.equal(f.c('stop.upstream_aborted'), 1)

    const later = new AbortController()
    const settled = swarmRuntime({
      model: 'mock',
      calls: () => 0,
      spendUsd: () => 0,
      // The Root ends only via finish_scan (repeated past the one `proves_run === 0` reflection).
      complete: async () => ({
        ...done(),
        text: '',
        toolCalls: [
          {
            id: 'f',
            type: 'function',
            function: { name: 'finish_scan', arguments: '{"disposition":"budget","summary":"x"}' },
          },
        ],
        finishReason: 'tool_calls',
      }),
    })
    await withSlots(1, () =>
      codingSwarmEngine.run(settled.rt, {
        target: TARGET,
        budgetUsd: 1,
        ...boundedRun(later.signal),
      }),
    )
    later.abort(new Error('after the run'))
    assert.equal(settled.c('stop.upstream_aborted'), undefined, 'no listener survives the run')
  })

  test('aborting the run signal mid-run stops every lane after its in-flight turn', async () => {
    const upstream = new AbortController()
    let calls = 0
    const f = swarmRuntime({
      model: 'mock',
      calls: () => calls,
      spendUsd: () => 0,
      complete: async () => {
        calls += 1
        upstream.abort(new Error('operator stop'))
        return {
          ...done(),
          text: '',
          toolCalls: [
            {
              id: `c${calls}`,
              type: 'function',
              function: { name: 'bash', arguments: '{"cmd":"true"}' },
            },
          ],
          finishReason: 'tool_calls',
        }
      },
    })
    await withSlots(3, () =>
      codingSwarmEngine.run(f.rt, { target: TARGET, budgetUsd: 1, ...boundedRun(upstream.signal) }),
    )
    assert.equal(f.c('stop.upstream_aborted'), 1)
    assert.ok(calls <= 3, `each lane stops after the in-flight turn (calls=${calls})`)
    assert.equal(f.c('stop.worker_failed'), undefined)
  })
})

describe('retry-backoff retires the unused RetryGovernor', () => {
  test('retry-backoff.ts exports zero RetryGovernor symbols', () => {
    const governorSymbols = Object.keys(retryBackoff).filter(k => k.includes('RetryGovernor'))
    assert.equal(governorSymbols.length, 0)
  })
})
