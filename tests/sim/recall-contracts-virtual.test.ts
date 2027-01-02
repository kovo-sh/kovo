/**
 * The recall contracts on the virtual clock. Their 64 seeds run in the `recall-contracts-virtual-shard-<k>.test.ts`
 * files, pinned complete here. Then each of five guards is taken out in memory, and exactly its contract trips. One
 * process holds all five edits, each behind a switch: a guard's cell runs with every edit off, then with its own on.
 *
 * @recall-contracts-lane virtual
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { rmSync } from 'node:fs'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { MessageChannel, Worker } from 'node:worker_threads'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'
import { storeScratchDir } from '../helpers/store-scratch-root.ts'
import type { LedgerFaultSpec } from '../scenarios/fault-injection-hook.ts'
import { SWARM } from './recall-contracts.ts'
import { startCells, whilePlanted } from './recall-contracts-cli.ts'
import { assertLaneCovered } from './recall-contracts-shards.ts'
import type { TwinMode } from './sim-loopback-edge.ts'
import { createSimProvider, createSimTapes } from './sim-provider.ts'
import { createSimRuntime } from './sim-runtime.ts'
import { labEnv } from './sim-scan.ts'

test('the shard files own every virtual seed', () => assertLaneCovered('virtual'))

interface Mutant {
  /** The contract that must trip, and nothing else. */
  readonly contract: string
  readonly scenario: string
  readonly twin: TwinMode
  /** `replace` maps the source text of "this edit is on" to the edited source. */
  readonly fault: Pick<LedgerFaultSpec, 'file' | 'find'> & {
    readonly replace: (on: string) => string
  }
}

const MUTANTS: Readonly<Record<string, Mutant>> = {
  'a stored PRG form loses the name of its credential pair': {
    contract: 'verify.kis.live_replay_parity',
    ...{ scenario: 'prg-kis-replay', twin: 'vulnerable' },
    fault: {
      file: 'src/server/verify/replay/kis-param-pair-seal.ts',
      find: 'const pair = sealedPair(segment, shield)',
      replace: on => `const pair = ${on} ? null : sealedPair(segment, shield)`,
    },
  },
  'a stopped worker keeps its lead': {
    contract: 'engine.board.lead_claim_conservation',
    ...{ scenario: SWARM, twin: 'hardened' },
    fault: {
      file: 'src/server/engine/coding-swarm/board-lead-lifecycle.ts',
      find: 'this.releaseWorkerClaims(e.workerId, e.seq)',
      replace: on => `this.releaseWorkerClaims(${on} ? 'nobody' : e.workerId, e.seq)`,
    },
  },
  'a rewritten prompt head is sent as it is': {
    contract: 'engine.kv.frozen_head_sent',
    ...{ scenario: 'kv-head-drift', twin: 'hardened' },
    fault: {
      file: 'src/server/engine/live-turn-kv-prefix.ts',
      find: 'if (headHash !== state.hash) {',
      replace: on => `if (!${on} && headHash !== state.hash) {`,
    },
  },
  'a fork is served at the live origin': {
    contract: 'verify.prove_fork.dial_isolated',
    ...{ scenario: SWARM, twin: 'hardened' },
    fault: {
      file: 'tests/sim/sim-engine-exec.ts',
      find: 'const origin = target.openFork(forkId, s0)',
      replace: on =>
        `const forked = target.openFork(forkId, s0); const origin = ${on} ? target.origin : forked`,
    },
  },
  'finish_scan is accepted over running workers': {
    contract: 'engine.swarm.finish_scan_drain_conservation',
    ...{ scenario: SWARM, twin: 'hardened' },
    fault: {
      file: 'src/server/engine/coding-swarm/root-orchestration.ts',
      find: 'const inFlight = spent ? null : this.childrenInFlight()',
      replace: on => `const inFlight = spent || ${on} ? null : this.childrenInFlight()`,
    },
  },
}

describe('sim:foreign_async names stray real timers only', () => {
  /** Three overlapping model calls, each under a real request timeout as the SDK arms it; `stray` plants one more. */
  async function modelCalls(stray: boolean) {
    const runtime = createSimRuntime(1)
    const { seams, profiles } = createSimProvider({
      ...{ seed: 1, runtime, latency: createSimTapes(1).latency },
      profiles: [{ id: 'lead', fault: () => undefined }],
      model: { sessions: { registerSession: () => {} }, send: async () => new Response('ok') },
      brain: () => assert.fail('the stub model plans nothing'),
    })
    const call = async (session: string): Promise<void> => {
      const timeout = setTimeout(() => {}, 60_000)
      try {
        const headers = { 'x-session-id': session }
        await seams.fetch!(`${profiles[0]!.endpoint}/responses`, { method: 'POST', headers })
      } finally {
        clearTimeout(timeout)
      }
    }
    let raw: NodeJS.Timeout | undefined
    try {
      await runtime.run(async () => {
        if (stray) raw = setTimeout(() => {}, 60_000)
        await Promise.all(['a', 'b', 'c'].map(call))
      })
    } finally {
      clearTimeout(raw)
    }
    return runtime
  }

  test('attributed request timeouts, armed and released call by call, are clean', async () =>
    (await modelCalls(false)).assertClean())

  test('one unattributed real timer beside them is caught', async () => {
    const runtime = await modelCalls(true)
    assert.throws(() => runtime.assertClean(), /sim:foreign_async.*Timeout=4 attributed=3/)
  })

  test('a settle leaves the core to the worker thread it waits for', async () => {
    const runtime = createSimRuntime(1)
    const late = `const { workerData } = require('node:worker_threads')
setTimeout(() => workerData.postMessage('done'), 200)`
    const { port1, port2 } = new MessageChannel()
    const worker = new Worker(late, { eval: true, workerData: port2, transferList: [port2] })
    try {
      await runtime.run(async () => void (await once(port1, 'message')))
    } finally {
      port1.close()
      await worker.terminate()
    }
    runtime.assertClean()
    const { busyTurns, settleRealMs } = runtime.stats()
    assert.ok(busyTurns > 0, 'the settle saw the worker')
    // Every turn but the first blocks for about 1 ms; a spinning settle takes hundreds a millisecond.
    assert.ok(busyTurns <= 2 * settleRealMs, `${busyTurns} busy turns in ${settleRealMs} ms`)
  })

  test('the lab `docker` takes a late statement before it fails, so no reaper polls it', async t => {
    const dir = storeScratchDir('kovo-sim-docker-')
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const env = { ...process.env, ...labEnv(dir) }
    const host = { defer: (kill: () => Promise<void>) => t.after(kill) }
    const { child } = spawnDisposable(host, 'docker', ['exec', '-i', 'none', 'sqlite3'], { env })
    const closed = once(child, 'close')
    // Long enough for one that fails unread to be gone.
    await delay(200)
    assert.equal(child.exitCode, null, 'it waits for its statement')
    child.stdin!.write('SELECT 1;\n')
    assert.deepEqual(await closed, [1, null])
  })
})

describe('each guard taken out trips its own contract', () => {
  const mutants = Object.entries(MUTANTS)
  const runOf = ({ scenario, twin }: Mutant, fault: string | null) =>
    ({ lane: 'virtual', scenario, twins: [twin], seeds: [1], fault }) as const
  // Three guards are met by the same cell: intact, it runs once for all of them.
  const intact = new Set<string>()
  const intactRunOf = (m: Mutant) => {
    const cell = `${m.scenario} ${m.twin}`
    if (intact.has(cell)) return []
    intact.add(cell)
    return [runOf(m, null)]
  }
  const cells = startCells(
    mutants.flatMap(([, m]) => [...intactRunOf(m), runOf(m, m.contract)]),
    mutants.map(([, { contract: id, fault }]) => ({
      ...{ ...fault, id, replace: fault.replace(whilePlanted(id)) },
    })),
  )
  for (const [name, { contract, scenario, twin }] of mutants)
    test(`${name}: ${contract}`, async () => {
      const intact = await cells.cell({ scenario, twin, seed: 1 })
      assert.equal(intact.failure, null)
      const broken = await cells.cell({ scenario, twin, seed: 1 }, contract)
      assert.deepEqual(broken.trips, [contract], broken.failure ?? 'held')
      assert.notEqual(broken.failure, null)
      if (name === mutants.at(-1)![0]) await cells.ended()
    })
})
