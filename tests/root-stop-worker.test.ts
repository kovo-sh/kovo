/**
 * Root `stop_worker` (< 5s, $0, no Docker / live LLM): each sub-worker runs on its own
 * `AbortSignal.any([runSignal, childController.signal])`, so the Root cancels ONE hung child (a provider call that only
 * returns on abort) without aborting its sibling or the run signal. The stopped child settles through the usual path
 * (`stopped_by_root` report with the Root's reason), its slot frees, and `finish_scan` is accepted afterwards instead of
 * being held forever by the hung child. A stop of an unknown worker or a repeated stop answers with raw host facts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const TARGET = 'http://app.test'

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

interface StopScript {
  readonly llm: SwarmLlmPort
  readonly rootSaw: () => string
  /** Facts captured when the Root first saw the hung child's `stopped_by_root` report. */
  readonly atStopReport: () => { runAborted: boolean } | null
  /** The sibling's own signal state when it replied (after the hung child was stopped). */
  readonly siblingAbortedAtReply: () => boolean | null
}

/**
 * Root: spawn `svc/hung` (w1) + `svc/ok` (w2); stop w1 (plus a stop of an unknown id and a repeated stop); wait for
 * w1's report, then release w2; wait for w2's report; finish. w1's provider call only settles on its abort signal.
 */
function stopScript(runSignal: AbortSignal): StopScript {
  let rootSaw = ''
  let siblingAbortedAtReply: boolean | null = null
  // Latched up front: the sibling's first turn may start after the Root already released it.
  const siblingGate = Promise.withResolvers<void>()
  let atStopReport: { runAborted: boolean } | null = null
  const brief = (m: { content?: string | null }, area: string) =>
    m.content?.includes(`, area ${area}]`) === true
  const llm = endsByTask({
    model: 'mock',
    calls: () => 0,
    spendUsd: () => 0,
    async complete(r) {
      if ((r.conversation?.id ?? '') === 'coordinator') {
        const turn = r.conversation?.turn ?? 0
        rootSaw = r.messages.map(m => m.content ?? '').join('\n')
        const stoppedSeen = /^report \{"workerId":"w1".*"status":"stopped_by_root"/m.test(rootSaw)
        const siblingSeen = /^report \{"workerId":"w2".*"status":"finished"/m.test(rootSaw)
        let tools
        if (turn === 0)
          tools = [
            call('spawn_worker', { duty: 'auditor', area: 'svc/hung', brief: 'hangs' }, 0),
            call('spawn_worker', { duty: 'auditor', area: 'svc/ok', brief: 'works' }, 1),
          ]
        else if (turn === 1)
          tools = [
            call('stop_worker', { workerId: 'w1', reason: 'stuck on one provider call' }, 0),
            call('stop_worker', { workerId: 'w9', reason: 'unknown' }, 1),
            call('stop_worker', { workerId: 'w1', reason: 'again' }, 2),
          ]
        else if (!stoppedSeen || !siblingSeen) {
          if (stoppedSeen && atStopReport === null) {
            atStopReport = { runAborted: runSignal.aborted }
            siblingGate.resolve()
          }
          return { ...done(), text: 'Waiting for the workers.' }
        } else tools = [call('finish_scan', { disposition: 'inconclusive', summary: 'done' }, 0)]
        return { ...done(), text: '', toolCalls: tools, finishReason: 'tool_calls' }
      }
      const signal = r.signal
      assert.ok(signal, 'every child turn carries its own abort signal')
      if (r.messages.some(m => brief(m, 'svc/hung')))
        return new Promise((_, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason), { once: true })
        })
      await siblingGate.promise
      siblingAbortedAtReply = signal.aborted
      return done()
    },
  })
  return {
    llm,
    rootSaw: () => rootSaw,
    atStopReport: () => atStopReport,
    siblingAbortedAtReply: () => siblingAbortedAtReply,
  }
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
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: {
      rootDir: '/repo',
      readSlice: async () => '',
      listFiles: async () => ['svc/hung/a.ts', 'svc/ok/b.ts'],
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  return { rt, c: (k: string) => counters.get(`coding_swarm.${k}`) }
}

describe('Root stop_worker cancels one child through its own abort signal', () => {
  test('a hung child is stopped alone; the sibling and run keep going; finish_scan is accepted', async () => {
    const runSignal = AbortSignal.timeout(20_000)
    const script = stopScript(runSignal)
    const f = swarmRuntime(script.llm)
    await withEnv({ KOVO_WORKER_CONCURRENCY: '4' }, () =>
      codingSwarmEngine.run(f.rt, {
        target: TARGET,
        budgetUsd: 1,
        signal: runSignal,
        deadlineMs: undefined,
      }),
    )
    assert.equal(f.c('root.tool.stop_worker'), 3)
    assert.equal(f.c('worker.stop_requested_by_root'), 1, 'a repeated stop never aborts twice')
    assert.equal(f.c('worker.stop.stopped_by_root'), 1)
    assert.equal(f.c('worker.stop.finished'), 1, 'the sibling settles on its own reply')
    assert.equal(f.c('worker.stop.aborted'), undefined, 'the run signal never aborted a child')
    assert.equal(f.c('stop.finished'), 1, 'the Root finish_scan ended the run')
    assert.deepEqual(script.atStopReport(), { runAborted: false })
    assert.equal(script.siblingAbortedAtReply(), false, 'the sibling signal never aborted')
    const saw = script.rootSaw()
    assert.match(saw, /stop requested for w1/)
    assert.match(saw, /stop_worker refused: w9 is not running/)
    assert.match(saw, /w1 is already stopping/)
    assert.match(saw, /stopped_by_root \(reason: stuck on one provider call\)/)
  })
})
