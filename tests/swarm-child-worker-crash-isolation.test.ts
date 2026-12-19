/**
 * Child worker crash isolation (< 5s, $0, no Docker / live LLM): a coding-swarm child dying on an unexpected
 * non-provider throw (a `TypeError`, an `AggregateError` of a socket reset + a bad chunk) retires ALONE as
 * `failed_isolated` with its unwrapped causes in the report summary the Root reads, while its sibling settles and the run
 * finishes (never `stop.worker_failed`). The run's failure settlement and the bench trajectory classifier surface the
 * same unwrapped `AggregateError.errors[]` causes instead of an empty `AggregateError: `.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  classifySwarmRunFailure,
  failureCauseCodesOf,
  SwarmRunFailedError,
} from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import {
  describeFailure,
  failureCausesOf,
} from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { outcomeFields, runOutcomeOf } from '../scripts/lib/bench-trajectory-classify.mts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'

const TARGET = 'http://app.test'
const AREAS = ['svc/api', 'svc/web', 'svc/jobs']

const aggregateCrash = (): AggregateError =>
  new AggregateError([new Error('ECONNRESET'), new TypeError('bad chunk')])

const done = (): SwarmLlmResponse => ({
  text: 'done',
  toolCalls: [],
  finishReason: 'stop',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  model: 'mock',
})

const call = (name: string, args: unknown, i: number) => ({
  id: `c${i}`,
  type: 'function' as const,
  function: { name, arguments: JSON.stringify(args) },
})

/** A scripted Root: spawn one `verify` child per area, wait until all settled, finish. svc/web + svc/jobs crash. */
function crashingLlm(jobsCrash: () => unknown = aggregateCrash): {
  llm: SwarmLlmPort
  rootSaw: () => string
} {
  let settled = 0
  let rootSaw = ''
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => 0,
    spendUsd: () => 0,
    async complete(r) {
      if ((r.conversation?.id ?? '') === 'coordinator') {
        rootSaw += r.messages.map(m => m.content ?? '').join('\n')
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
      const brief = (m: { content?: string | null }, area: string) =>
        m.content?.includes(`, area ${area}]`)
      if (r.messages.some(m => brief(m, 'svc/web')))
        throw new TypeError('undefined is not a function')
      if (r.messages.some(m => brief(m, 'svc/jobs'))) throw jobsCrash()
      return done()
    },
  }
  return { llm, rootSaw: () => rootSaw }
}

function swarmRuntime(llm: SwarmLlmPort) {
  const counters = new Map<string, number>()
  let sends = 0
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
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
  return { rt, c: (k: string) => counters.get(`coding_swarm.${k}`) }
}

describe('unexpected child worker throws are isolated, never the whole run', () => {
  test('a TypeError child and an AggregateError child retire alone; the sibling settles and the run finishes', async () => {
    const { llm, rootSaw } = crashingLlm()
    const f = swarmRuntime(llm)
    await withEnv({ KOVO_WORKER_CONCURRENCY: '4' }, () =>
      codingSwarmEngine.run(f.rt, {
        target: TARGET,
        budgetUsd: 1,
        signal: AbortSignal.timeout(20_000),
      }),
    )
    assert.equal(f.c('worker.started'), 3)
    assert.equal(f.c('worker.failed_isolated.unexpected'), 2)
    assert.equal(
      f.c('worker.failed_isolated.aggregate_causes'),
      2,
      'the AggregateError child unwrapped into 2 causes',
    )
    assert.equal(f.c('worker.stop.failed_isolated'), 2)
    assert.equal(f.c('llm.failure.isolated'), undefined, 'not a provider outage')
    assert.equal(f.c('stop.finished'), 1, 'the Root finished the run')
    assert.equal(f.c('stop.worker_failed'), undefined, 'one crashing child never aborts the swarm')
    // The Root's wait_for_workers report names WHY each child died, with the AggregateError unwrapped.
    const saw = rootSaw()
    assert.match(saw, /undefined is not a function/)
    assert.match(saw, /ECONNRESET/)
    assert.match(saw, /bad chunk/)
  })

  test('a non-isolatable provider failure bundled in an AggregateError still fails the run closed', async () => {
    const bad = new ProviderFailureError('HTTP 400', { kind: 'rate_limited', status: 400 })
    const { llm } = crashingLlm(() => new AggregateError([new Error('ECONNRESET'), bad]))
    const f = swarmRuntime(llm)
    await assert.rejects(
      withEnv({ KOVO_WORKER_CONCURRENCY: '4' }, () =>
        codingSwarmEngine.run(f.rt, {
          target: TARGET,
          budgetUsd: 1,
          signal: AbortSignal.timeout(20_000),
        }),
      ),
      (err: unknown) =>
        err instanceof SwarmRunFailedError &&
        /Error: ECONNRESET/.test(err.message) &&
        failureCauseCodesOf(err.message).includes('Error'),
    )
    assert.equal(
      f.c('stop.worker_failed'),
      1,
      'the shared provider rejected the request: fail closed',
    )
    assert.equal(f.c('llm.failure.isolated'), undefined)
  })

  test('causes unwrap AggregateError.errors[] and cause chains (cycle-safe)', () => {
    const coded = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
    const nested = new Error('stream failed', { cause: new AggregateError([coded]) })
    assert.deepEqual(
      failureCausesOf(nested).map(c => [c.name, c.code, c.message]),
      [
        ['Error', null, 'stream failed'],
        ['Error', 'ECONNRESET', 'socket hang up'],
      ],
    )
    const loop = new Error('loop') as Error & { cause?: unknown }
    loop.cause = loop
    assert.equal(failureCausesOf(loop).length, 1)
    assert.equal(
      describeFailure(aggregateCrash()),
      'AggregateError:  [Error: ECONNRESET; TypeError: bad chunk]',
    )
  })
})

describe('failure settlement + bench trajectory classifier keep the unwrapped causes', () => {
  test('SwarmRunFailedError names every AggregateError child; the classifier reads its cause codes', () => {
    const failures = [aggregateCrash()]
    const settlement = classifySwarmRunFailure(failures, { provesRun: 0, confirmed: 0 })
    assert.deepEqual(settlement, { kind: 'engine_failure' })
    const err = new SwarmRunFailedError(failures, settlement, 'coding-swarm')
    assert.match(err.message, /Error: ECONNRESET; TypeError: bad chunk/)
    assert.deepEqual(failureCauseCodesOf(err.message), ['Error', 'TypeError'])

    const failed = {
      id: 7,
      at: 1,
      detail: { errorName: err.name, error: err.message, settlement, stopReason: 'worker_failed' },
    }
    const outcome = runOutcomeOf(null, failed)
    assert.equal(outcome.kind, 'failed')
    const code = (v: unknown): string | null => (typeof v === 'string' ? v : null)
    assert.deepEqual(outcomeFields(outcome, code).failure, {
      errorName: 'SwarmRunFailedError',
      settlement: 'engine_failure',
      causes: ['Error', 'TypeError'],
    })
    // A failure without the engine's causes head keeps the old shape (no invented causes).
    const bare = runOutcomeOf(null, { id: 8, at: 1, detail: { errorName: 'Error', error: 'boom' } })
    assert.deepEqual(outcomeFields(bare, code).failure, { errorName: 'Error', settlement: null })
  })

  test('an AggregateError whose every child is a provider outage still settles provider_outage_no_progress', () => {
    const outage = new AggregateError([
      new ProviderFailureError('HTTP 529', { kind: 'server', status: 529 }),
      new ProviderFailureError('HTTP 429', { kind: 'rate_limited', status: 429 }),
    ])
    const s = classifySwarmRunFailure([outage], { provesRun: 0, confirmed: 0 })
    assert.equal(s.kind, 'provider_outage_no_progress')
    const mixed = new AggregateError([
      new ProviderFailureError('HTTP 529', { kind: 'server', status: 529 }),
      new TypeError('x'),
    ])
    assert.deepEqual(classifySwarmRunFailure([mixed], { provesRun: 0, confirmed: 0 }), {
      kind: 'engine_failure',
    })
  })
})
