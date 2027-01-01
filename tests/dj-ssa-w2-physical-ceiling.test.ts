/**
 * Physical accounting of a swarm run (Rung 1, no network, no Docker), each case on the real component:
 *   - the agent ceiling counts the slots free in live `MemAvailable`, so a run out of memory stops spawning (and resumes);
 *   - an agent's fork-checkout wait, through the production seam bridge and prove host, is no productive agent time;
 *   - two workers never both win one lead, whichever of the listed open ones they pick;
 *   - a lead wakes a parked Root only while no running worker has reached the wire.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  resolveSwarmAgentHostCeiling,
  SWARM_AGENT_HOST_MEMORY_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { AgentBurnMeter } from '../src/server/engine/coding-swarm/root-burn-meter.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  RootWorkerEvents,
  type LiveWorkerCounters,
} from '../src/server/engine/coding-swarm/root-worker-events.ts'
import type { RootWakeSlots } from '../src/server/engine/coding-swarm/root-wake-state.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { boardLeadHost, FINISHED } from './helpers/swarm-board-test-factory.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const SLOT = SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent
const newBoard = () => new SwarmBoard(() => assert.fail('no truncation expected'))
const settle = () => new Promise(resolve => setImmediate(resolve))

function postLead(board: SwarmBoard, workerId: string, route: string): number {
  const anchor = { origin: null, route: operationKey(route), oracle: null }
  return board.postLead(workerId, 'src', `flaw on ${route}`, { kind: 'model_authored' }, anchor)
    .event.seq
}

describe('host agent ceiling', () => {
  it('admits nobody past the running agents once MemAvailable is spent, containerless ones included', () => {
    const at = (memAvailableBytes: number, containerized: number, containerless: number) =>
      resolveSwarmAgentHostCeiling(
        { memAvailableBytes, standbyReserveBytes: SLOT },
        { containerized, containerless, unopened: 0 },
      )
    assert.equal(at(0, 1, 36), 37)
    assert.equal(at(SLOT, 1, 36), 37, 'the standby reserve is not free memory')
    assert.equal(at(3 * SLOT, 1, 36), 39)
    assert.equal(at(0, 0, 0), 1, 'never below the Root')
  })

  it('is read live: spawns stop when memory runs out and resume when it is freed', async () => {
    let running = 0
    let freeSlots = 8
    const zero = { authz: 0, nonAuthz: 0 }
    const host: RootOrchestrationHost = {
      ...emptySurfaceHost(),
      launch: () => void (running += 1),
      isRunning: () => true,
      stopWorker: () => 'not_running',
      activeChildren: () => running,
      workerLeases: () => ({ containerless: running, unopened: 0 }),
      uncollectedReports: () => 0,
      provesRun: () => zero,
      confirmed: () => zero,
      unresolvedTransportErrorProves: () => 0,
      repeatedRejectClasses: () => [],
      proveRejects: () => ({
        split: {
          policySealed: 0,
          notApplicable: 0,
          noRound: 0,
          hostUnarmed: 0,
          kernelOpen: 0,
          transient: 0,
        },
      }),
      forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
      authenticatedPersonaSends: () => [],
      personaExchanges: () => [],
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(50, 0),
      elapsedSec: () => 1,
      counter: () => {},
    }
    const root = new RootOrchestrator({
      cfg: { budgetUsd: 50, deadlineMs: 600_000 },
      board: newBoard(),
      host,
      rootId: 'root',
      hostMemory: () => ({ memAvailableBytes: freeSlots * SLOT, standbyReserveBytes: 0 }),
      leadPacket: () => null,
      now: () => 0,
    })
    const spawn = async (): Promise<string> => {
      const args = JSON.stringify({ duty: 'prover', area: 'src', brief: 'x' })
      const call = { name: 'spawn_worker', arguments: args }
      const out = await root.dispatch({ id: 'c', type: 'function', function: call })
      assert.ok(out.kind === 'output')
      return out.text
    }
    assert.match(await spawn(), /^spawned w1 /)
    freeSlots = 0
    assert.match(await spawn(), /refused: active_children=1 max_children=1$/)
    freeSlots = 1
    assert.match(await spawn(), /^spawned w2 /)
  })
})

describe('fork-checkout waits and the burn meter', () => {
  it('credits one agent for its overlapping checkouts, and nobody for a round no agent called', async t => {
    const asked: (() => void)[] = []
    const seam = await createSeamScanRuntime({
      target: 'http://127.0.0.1:9',
      forkUniverse: {
        kind: 'bound',
        port: {
          forkability: forkableAtS0,
          fork: async () => {
            await new Promise<void>(answer => asked.push(answer))
            return { kind: 'unavailable', reason: 'engine_unforkable' }
          },
        },
      },
    })
    t.after(() => seam.dispose())
    const clock = { sec: 0 }
    const meter = new AgentBurnMeter(
      {
        spendUsd: () => 0,
        elapsedSec: () => clock.sec,
        activeChildren: () => 1,
        counter: () => {},
      },
      0,
    )
    meter.sample()
    let begun = 0
    seam.forkWaits.bind(() => {
      begun += 1
      return meter.beginStall()
    })
    const { signal } = new AbortController()
    const caller = {
      kind: 'swarm_worker',
      workerId: 'w1',
      signal,
      sessionEnd: signal,
      refusedWrites: { refusedWrite: () => {} },
    } as const
    const script = 'await kovo.fork(async () => 1); return 1'
    const until = async (n: number) => {
      while (asked.length < n) await settle()
    }

    const rounds = [1, 2].map(() => seam.kernel.runExploreScript({ script, caller }))
    await until(2)
    assert.equal(begun, 1, 'two checkouts, one waiting agent')
    clock.sec = 10
    asked[0]!()
    await rounds[0]
    clock.sec = 15
    asked[1]!()
    await rounds[1]
    clock.sec = 20
    assert.deepEqual(meter.sample(), {
      totalElapsedSec: 20,
      creditedStallSec: 15,
      activeTurnAgentSec: 2 * 20 - 15,
    })

    const unowned = seam.kernel.runExploreScript({ script })
    await until(3)
    asked[2]!()
    await unowned
    assert.equal(begun, 1)
  })
})

describe('kovo-board claim of a listed open lead', () => {
  const boardWith = (...routes: string[]) => {
    const board = newBoard()
    const seqs = routes.map(r => postLead(board, 'w9', r))
    const sources = new SourceRouteSink()
    const run = (workerId: string, ...argv: string[]) =>
      runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
    return { board, seqs, run }
  }

  it('gives a lead two concurrent workers pick to one of them; the other takes the next listed one', async () => {
    const { seqs, run } = boardWith('GET /a', 'GET /b')
    const claims = await Promise.all(
      ['w1', 'w2'].map(async w => {
        await settle()
        return run(w, 'claim', String(seqs[0]))
      }),
    )
    assert.deepEqual(
      claims.map(c => c.exitCode),
      [0, 2],
    )
    assert.match(claims[0]!.text, /flaw on GET \/a/)
    const listed = run('w2', 'leads', '--open').text
    assert.match(listed, new RegExp(`^\\[open\\] #${seqs[1]} [^\\n]*$`))
    assert.match(run('w2', 'claim', String(seqs[1])).text, new RegExp(`^claimed #${seqs[1]} `))
    assert.deepEqual(run('w3', 'leads', '--open'), { exitCode: 0, text: 'no open leads' })
  })

  it('lists again a lead whose holder stopped, and refuses the retired --next-lead', () => {
    const { board, seqs, run } = boardWith('GET /a', 'GET /b')
    assert.equal(run('w1', 'claim', String(seqs[0])).exitCode, 0)
    for (const args of [['--next-lead'], ['--next-lead', '3']]) {
      const out = run('w2', 'claim', ...args)
      assert.equal(out.exitCode, 2)
      assert.match(out.text, /--next-lead is retired; nothing was claimed/)
    }
    assert.equal(run('w2', 'claim', String(seqs[1])).exitCode, 0)
    board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    assert.match(run('w2', 'claim', String(seqs[0])).text, new RegExp(`^claimed #${seqs[0]} `))
  })
})

describe('a lead and a parked Root', () => {
  function parkedRoot(running: readonly Partial<LiveWorkerCounters>[], slots: RootWakeSlots) {
    const board = newBoard()
    const events = new RootWorkerEvents({
      board,
      runtime: virtualHostRuntime(),
      rootId: 'coordinator',
      running: () =>
        running.map((w, i) => ({
          ...{ workerId: `w${i + 1}`, area: 'src', status: 'running' as const, turns: 1 },
          ...{ wireHops: 0, proves: 0, confirmed: 0, elapsedSec: 1, ...w },
        })),
      counter: () => {},
    })
    running.forEach((_, i) => events.started(`w${i + 1}`))
    board.listen(() => events.wake())
    const stop = new AbortController()
    let awake = false
    const parked = events.parkUntilEvent(stop.signal, () => slots).then(() => void (awake = true))
    const isAwake = async () => {
      await settle()
      return awake
    }
    return { board, isAwake, end: () => (stop.abort(), parked) }
  }

  for (const [label, running] of [
    ['only read', [{}, {}]],
    ['sent requests', [{}, { wireHops: 1 }]],
    ['run a prove', [{}, { proves: 1 }]],
  ] as const) {
    it(`wakes on a lead while a prover slot is free, when its workers have ${label}`, async () => {
      const r = parkedRoot(running, {
        activeProvers: 1,
        liveMaxProvers: 2,
      })
      assert.equal(await r.isAwake(), false)
      postLead(r.board, 'w1', 'GET /a')
      assert.equal(await r.isAwake(), true)
      await r.end()
    })

    it(`stays parked on a lead with every prover slot taken, when its workers have ${label}`, async () => {
      const r = parkedRoot(running, {
        activeProvers: 2,
        liveMaxProvers: 2,
      })
      postLead(r.board, 'w1', 'GET /a')
      assert.equal(await r.isAwake(), false)
      r.board.postNote('w1', 'the login form is broken')
      assert.equal(await r.isAwake(), true)
      await r.end()
    })
  }
})
