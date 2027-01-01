/**
 * A lead is off `open_leads` only while a worker holds its claim, or once its exact route and oracle is confirmed on
 * the board. A holder that stops without that gives the lead back (`$0`, no LLM).
 */
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard, type LeadAnchor } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { FINISHED } from './helpers/swarm-board-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const ANCHOR: LeadAnchor = {
  origin: null,
  route: operationKey('GET /api/invoices/:id'),
  oracle: 'cross_tenant_read',
}

/** A Root over the real board; `running` is the worker pool's live set (a worker leaves it when it stops). */
function rootHarness() {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const running = new Set<string>()
  const host: RootOrchestrationHost = {
    launch: spec => void running.add(spec.workerId),
    isRunning: id => running.has(id),
    stopWorker: () => 'not_running',
    activeChildren: () => running.size,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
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
    ...emptySurfaceHost(),
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(20, 0),
    elapsedSec: () => 1,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 20, concurrencyTopology: { explicitOverride: 8 }, deadlineMs: undefined },
    ...{ board, host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
  })
  const spawn = async (args: object): Promise<void> => {
    const raw = JSON.stringify({ duty: 'prover', area: 'src/api', brief: 'prove it', ...args })
    const call = { name: 'spawn_worker', arguments: raw }
    const out = await root.dispatch({ id: 'c', type: 'function', function: call })
    assert.match(out.kind === 'output' ? out.text : '', /^spawned w\d+ /)
  }
  /** `kovo-board claim`, as a worker about to prove the lead runs it. */
  const claim = (seq: number, id: string): void => {
    const out = board.leads.claim(seq, id, { readWire: cursor => ({ rows: [], cursor }) })
    assert.equal(out.kind, 'claimed')
  }
  /** The footer's `open_leads` count (the segment is elided at 0). */
  const open = (): number => Number(/ open_leads=(\d+)/.exec(root.hostFacts())?.[1] ?? '0')
  const confirm = (receiptId: string, oracle: string, op: string): void => {
    const proof = { kind: 'worker_script', scriptSource: 'return 1' } as const
    const settles = confirmedOracleRefs(oracle, [])
    const base = { kind: 'agentic', workerId: 'w1', receiptId, settles, proof } as const
    assert.ok(
      board.markConfirmed({ ...base, oracle, operationKey: operationKey(op), origin: null }),
    )
  }
  const stop = (id: string): void => {
    running.delete(id)
    board.recordWorkerLifecycle(id, { phase: 'stopped', cause: FINISHED })
  }
  return { board, running, spawn, claim, open, confirm, stop }
}

describe('a lead is hidden by its holder or its own confirmation only', () => {
  test('a worker that stops unconfirmed gives its lead back, and the host starts nobody on it', async () => {
    const h = rootHarness()
    await h.spawn({})
    const { seq } = h.board.postLead(
      'w1',
      'src/api',
      'owner check skipped',
      { kind: 'model_authored' },
      ANCHOR,
    ).event
    assert.equal(h.open(), 1)
    h.claim(seq, 'w1')
    assert.equal(h.open(), 0, 'its poster proves it')
    h.stop('w1')
    assert.equal(h.open(), 1)
    assert.equal(h.running.size, 0, "what it left open is the Root's")
  })

  test('only a confirmation of the exact route and oracle keeps it hidden after the stop', () => {
    const h = rootHarness()
    h.board.postLead('w9', 'src/api', 'owner check skipped', { kind: 'model_authored' }, ANCHOR)
    h.claim(1, 'w1')
    h.stop('w1')
    h.confirm('r1', 'cross_tenant_read', 'GET /api/notes/:id')
    h.confirm('r2', 'cross_tenant_read', 'DELETE /api/invoices/:id')
    h.confirm('r3', 'mass_assignment', 'GET /api/invoices/:id')
    assert.equal(h.open(), 1, 'another route, method or oracle settles nothing')
    h.confirm('r4', 'cross_tenant_read', 'GET /api/invoices/:id')
    assert.equal(h.open(), 0)
  })

  test('a worker spawned on a lead holds it only once it claims it', async () => {
    const h = rootHarness()
    h.board.postLead('w9', 'src/api', 'owner check skipped', { kind: 'model_authored' }, ANCHOR)
    const attempt = { group: 'g1', k: 2 }
    await h.spawn({ lead: 1, attempt })
    await h.spawn({ lead: 1, attempt })
    assert.equal(h.open(), 1)
    h.claim(1, 'w2')
    assert.equal(h.open(), 0)
    h.stop('w1')
    assert.equal(h.open(), 0, 'a worker that holds no claim gives back nothing')
  })
})
