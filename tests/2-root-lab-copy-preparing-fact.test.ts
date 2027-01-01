/**
 * The Root's `lab_copy` footer fact (Rung 1, `$0`, < 5s, no Docker / live LLM): the real `startRunForkPrewarm` over a
 * fork port whose first copy the test holds open, read through the seam's host facts by a real coordinator run.
 *   - while the first copy is prepared every Root turn after the opening one reads its whole elapsed seconds and what waits for it;
 *   - it disappears once the prewarm settles, however it ends, without a `lab_copy=none`;
 *   - a run that prepares nothing never shows it, and nothing here gates a tool call.
 */
import assert from 'node:assert/strict'
import { after, describe, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import { seamHostFactsOf } from '../src/server/engine/coding-swarm/swarm-host-facts.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  labForkDbSnapshots,
  RunLabCopy,
  runForkUniverseBinding,
  startRunForkPrewarm,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app-a.test'
const IDLE = { kind: 'idle' } as const
const preparing = (sec: number) =>
  `lab_copy=preparing(${sec}s; kovo-run waits for it, spawn_worker and source reading do not)`

type Prewarmed = Awaited<ReturnType<LabForkPort['prewarm']>>

/** A started prewarm the test settles, on a clock the test moves. */
function heldPrewarm(sourceKind: 'llm' | 'null' = 'llm') {
  const clock = { ms: 5_000 }
  const now = () => clock.ms
  const held = Promise.withResolvers<Prewarmed>()
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: () => held.promise,
    fork: async () => ({ kind: 'unavailable', reason: 'engine_unforkable' }),
  }
  const labCopy = new RunLabCopy(now)
  const handle = startRunForkPrewarm({
    runId: 'run-1',
    forkUniverse: boundForkUniverse(port),
    labCopy,
    sourceKind,
    runSignal: new AbortController().signal,
    now,
    event: () => {},
  })
  return { clock, held, labCopy, done: handle.done }
}

/**
 * Runs a Root of four turns over `labCopy`: the `[host progress]` line each turn after the opening one read (a session
 * opens on its brief alone).
 */
async function rootFooters(labCopy: RunLabCopy, afterTurn: (turn: number) => Promise<void>) {
  const footers: string[] = []
  let turns = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => 0,
    spendUsd: () => 0,
    async complete(r) {
      const turn = turns++
      const lines = r.messages
        .filter(m => m.role !== 'system')
        .flatMap(m => (m.content ?? '').split('\n'))
        .filter(line => line.includes('[host progress]'))
      assert.equal(lines.length, turn, 'one line per turn after the opening one')
      if (turn > 0) footers.push(lines.at(-1) ?? '')
      await afterTurn(turn)
      const [name, args] =
        turn < 3
          ? ['message_worker', { workerId: 'w9', message: 'status?' }]
          : ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]
      return {
        text: '',
        toolCalls: [
          {
            id: `c${turn}`,
            type: 'function' as const,
            function: { name: String(name), arguments: JSON.stringify(args) },
          },
        ],
        finishReason: 'tool_calls',
        usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
        model: 'mock',
      }
    },
  }
  const facts = seamHostFactsOf(
    createTestExecutionSeam({ storage: realRunStore(after).store, v9LabCopy: labCopy }),
    TARGET,
  )
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    labCopy: facts.labCopy,
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: {
      send: async () => assert.fail('no request is sent'),
      factLogCount: () => 0,
    },
    kernel: testKernelPort({ listOracles: () => ['bola'] }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: sourceRepoPort(),
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const signal = AbortSignal.timeout(20_000)
  await codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1, signal, deadlineMs: undefined })
  assert.equal(footers.length, 3, 'finish_scan was accepted on its first call')
  return footers
}

describe('Root lab_copy footer fact', () => {
  test('every turn reads it while the first copy is prepared, and it disappears once ready', async () => {
    const run = heldPrewarm()
    run.clock.ms += 3_999
    const [first, second, third] = await rootFooters(run.labCopy, async turn => {
      if (turn === 1) run.clock.ms += 90_000
      if (turn !== 2) return
      run.held.resolve({ kind: 'ready' })
      await run.done
    })
    assert.ok(first?.includes(preparing(3)), first)
    assert.ok(second?.includes(preparing(93)), second)
    assert.ok(third?.includes('[host progress]'), third)
    assert.equal(third?.includes('lab_copy'), false, third)
  })

  test('an unchanged elapsed second is still stated: absence only ever means settled', async () => {
    const run = heldPrewarm()
    const footers = await rootFooters(run.labCopy, async () => {})
    for (const footer of footers) assert.ok(footer.includes(preparing(0)), footer)
    run.held.resolve({ kind: 'ready' })
    await run.done
  })

  test('a run that prepares no copy never shows it', async () => {
    const footers = await rootFooters(heldPrewarm('null').labCopy, async () => {})
    for (const footer of footers) assert.equal(footer.includes('lab_copy'), false, footer)
    const labCopy = new RunLabCopy(() => 0)
    await startRunForkPrewarm({
      runId: 'run-1',
      forkUniverse: runForkUniverseBinding(null, 'run-1', { kind: 'lab' }, labForkDbSnapshots),
      labCopy,
      sourceKind: 'llm',
      runSignal: new AbortController().signal,
      now: () => 0,
      event: () => {},
    }).done
    assert.deepEqual(labCopy.state(), IDLE)
  })

  test('a copy that is given up is idle too', async () => {
    const ends: ((held: PromiseWithResolvers<Prewarmed>) => void)[] = [
      held => held.resolve({ kind: 'unavailable', reason: 'fork_peers_unreachable' }),
      held => held.resolve({ kind: 'aborted' }),
      held => held.reject(new Error('standby launch failed')),
    ]
    for (const end of ends) {
      const run = heldPrewarm()
      assert.deepEqual(run.labCopy.state(), { kind: 'preparing', elapsedSec: 0 })
      end(run.held)
      await run.done
      assert.deepEqual(run.labCopy.state(), IDLE)
    }
  })

  test('the static legend documents the key', () => {
    assert.match(renderRootProgressLegend(), /; lab_copy: [^;]+; /)
  })
})
