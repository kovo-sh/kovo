/**
 * `wait_for_workers` open leads are delta-only (`<5s`, `$0`): each wake reports the `kovo-board lead` notes posted
 * since the previous wake, plus the live `openLeadCount`, so worker spawns / stops never re-emit an unclaimed lead and a
 * steady-state wake carries zero lead rows; a lead whose claim was given back is listed again. No count cap: every new
 * lead is reported once.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { HOST_ONLY_TEST_WORKSPACES } from './helpers/inert-scan-runtime-ports.ts'
import { FINISHED } from './helpers/swarm-board-test-factory.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'

/** An idle pool (no running child: every `wait()` returns at once) over a fresh board. */
function idlePool() {
  const controller = new AbortController()
  const board = new SwarmBoard(() => {})
  const counters: string[] = []
  const llm: SwarmLlmPort = {
    model: 'fixture',
    calls: () => 0,
    spendUsd: () => 0,
    complete: () => new Promise(() => {}),
  }
  const rt = {
    hostRuntime: liveRuntimeAtWall(() => 0),
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
    workspaces: HOST_ONLY_TEST_WORKSPACES,
  } as unknown as MinimalSwarmRuntime
  const pool = new SwarmWorkerPool({
    rt,
    llm,
    board,
    refusedWrites: new RefusedWriteFrontier(),
    ledger: createSwarmRunLedger(),
    target: 'http://127.0.0.1:9/',
    sessionPrefix: 'wait-delta-test',
    signal: controller.signal,
    admitTurn: () => !controller.signal.aborted,
    budgetUsd: 1,
    deadlineMs: () => null,
    outage: UNMETERED_OUTAGE,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot: '/nonexistent',
    counter: name => void counters.push(name),
    failRun: err => {
      throw err
    },
  })
  const close = (): void => {
    controller.abort()
    pool.dispose()
    board.dispose()
  }
  return { pool, board, signal: controller.signal, counters, close }
}

describe('wait_for_workers: delta-only open leads', () => {
  it('reports each newly posted lead once, with the running total', { timeout: 2000 }, async () => {
    const { pool, board, signal, counters, close } = idlePool()
    try {
      board.postLead('w9', 'billing', 'billing lead', { kind: 'model_authored' })
      board.postLead('w9', 'web', 'web lead', { kind: 'model_authored' })
      const wake1 = await pool.wait(signal)
      assert.equal(wake1.openLeadCount, 2)
      assert.deepEqual(
        wake1.openLeads.map(l => l.text),
        ['billing lead', 'web lead'],
      )

      const wake2 = await pool.wait(signal)
      assert.equal(wake2.openLeadCount, 2, 'the Root always knows how many leads are open')
      assert.deepEqual(wake2.openLeads, [], 'an unchanged lead is never re-emitted')

      // A proving verify stop over the billing lead re-emits nothing (no host claim fold); one new lead opens.
      board.recordWorkerLifecycle('w5', { phase: 'spawned', area: 'billing' })
      board.recordWorkerLifecycle('w5', { phase: 'stopped', cause: FINISHED })
      board.postLead('w9', 'docs', 'docs lead', { kind: 'model_authored' })
      const wake3 = await pool.wait(signal)
      assert.equal(wake3.openLeadCount, 3)
      assert.deepEqual(
        wake3.openLeads.map(l => l.text),
        ['docs lead'],
        'only the new lead; worker lifecycle never re-emits an earlier one',
      )
      assert.equal(counters.filter(c => c === 'root.host_facts_injected').length, 2)

      // Claimed: not open. Its holder stops without settling it: open again, so listed again.
      board.leads.claim(1, 'w6', { readWire: cursor => ({ rows: [], cursor }) })
      const held = await pool.wait(signal)
      assert.deepEqual([held.openLeadCount, held.openLeads.length], [2, 0])
      board.recordWorkerLifecycle('w6', { phase: 'stopped', cause: FINISHED })
      const givenBack = await pool.wait(signal)
      assert.equal(givenBack.openLeadCount, 3)
      assert.deepEqual(
        givenBack.openLeads.map(l => l.text),
        ['billing lead'],
      )
    } finally {
      close()
    }
  })

  it('has no count cap: every newly opened lead is reported once', { timeout: 2000 }, async () => {
    const { pool, board, signal, close } = idlePool()
    try {
      for (let i = 0; i < 15; i++)
        board.postLead('w9', `area${i}`, `lead ${i}`, { kind: 'model_authored' })
      const wake1 = await pool.wait(signal)
      assert.equal(wake1.openLeads.length, 15)
      assert.equal(wake1.openLeadCount, 15)
      const wake2 = await pool.wait(signal)
      assert.equal(wake2.openLeads.length, 0)
      assert.equal(wake2.openLeadCount, 15)
    } finally {
      close()
    }
  })
})
