/**
 * One host Prover per lead, keyed by the lead's board seq alone: the queue, the claim a spawn takes, its transfer through
 * `kovo-board attach`, and the cancellation reported when a lead closes under a queued or running Prover. Real board, real
 * `kovo-board` verbs.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ContractViolationError,
  createContractScope,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  leadWireAnswerOf,
  type LeadProverCancellation,
  type LeadWireRow,
} from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { postWireFactLead } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { WorkerDispatchQueue } from '../src/server/engine/coding-swarm/worker-dispatch-queue.ts'
import type { WorkerStopCause } from '../src/server/engine/coding-swarm/worker-stop-cause.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { FINISHED, boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ORIGIN = toCanonicalOrigin('http://app-a.test')!
const ROUTE = operationKey('POST /api/notes')
const ORACLE = 'stored_xss'
const REFUSED = { universe: { kind: 'canonical' }, answer: leadWireAnswerOf(403) } as const
const ATTACH = ['--route', ROUTE, '--oracle', ORACLE]

function harness() {
  const { board } = factBoundBoard()
  const { leads } = board
  const rows: LeadWireRow[] = []
  const host = boardLeadHost({
    readWire: cursor => ({ rows: rows.slice(cursor), cursor: rows.length }),
  })
  const sources = new SourceRouteSink()
  const cancelled: LeadProverCancellation[] = []
  leads.onProverCancelled(c => void cancelled.push(c))
  const queue = () => leads.proverQueue().map(r => r.lead.seq)
  const post = (text: string, route: typeof ROUTE | null = ROUTE): number =>
    board.postLead(
      'w1',
      'src',
      text,
      { kind: 'model_authored' },
      { origin: null, route, oracle: ORACLE },
    ).event.seq
  /** What the host dispatcher does: claim a queued lead for the Prover it is about to launch. */
  const spawn = (workerId: string, seq: number) => {
    return leads.claimForSpawn(workerId, seq, host).kind
  }
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
  const ok = (workerId: string, ...argv: string[]) => {
    const out = run(workerId, ...argv)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  }
  const acquit = (workerId: string, seq: number) => {
    rows.push({ origin: ORIGIN, workerId, roundId: 'r1', op: ROUTE, persona: 'bob', ...REFUSED })
    ok(workerId, 'acquit', String(seq), '--basis', 'wire', '--round', 'r1', 'refused')
  }
  const confirm = (workerId: string) =>
    board.markConfirmed({
      ...{ kind: 'floor', workerId, oracle: ORACLE, receiptId: 'rcpt-1' },
      ...{ operationKey: ROUTE, origin: ORIGIN },
    })
  /** One bound wire anomaly on its own route, posted as the engine posts it. */
  const wireFact = (n: number): void =>
    postWireFactLead(
      {
        rt: { kernel: testKernelPort() },
        ...{ board, workerId: 'host', area: 'whole-target', sources },
      },
      {
        kind: 'principal_split',
        route: operationKey(`GET /api/r${n}`),
        servedBy: { origin: ORIGIN, target: true },
        detail: 'alice 200, bob 403',
        exchangeIds: [`e${n}`],
        origin: { kind: 'round', workerId: 'w1', roundId: 'r1' },
      },
    )
  const stop = (workerId: string, cause: WorkerStopCause = FINISHED) =>
    board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause })
  return { board, leads, host, cancelled, queue, post, wireFact, spawn, ok, acquit, confirm, stop }
}

describe('one Prover per leadId', () => {
  it('two leads on the same (origin, route, oracle) are two queue entries and two claims', () => {
    const h = harness()
    const [a, b] = [h.post('copy param'), h.post('prefill param')]
    assert.deepEqual(h.queue(), [a, b])
    assert.equal(h.spawn('w2', a), 'claimed')
    assert.deepEqual(h.queue(), [b])
    assert.equal(h.spawn('w3', a), 'refused')
    assert.equal(h.spawn('w3', b), 'claimed')
    assert.deepEqual(h.queue(), [])
    const holders = h.leads.rows().map(r => r.state.kind === 'claimed' && r.state.workerId)
    assert.deepEqual(holders, ['w2', 'w3'])
  })

  it('a Prover that stopped without settling its lead reopens it but never queues a second one', () => {
    const h = harness()
    const a = h.post('a')
    h.spawn('w2', a)
    h.stop('w2')
    assert.deepEqual([h.leads.openRows().length, h.queue()], [1, []])
    assert.deepEqual(h.cancelled, [])
  })

  it('a Prover lost to an infra outage queues its lead once more, and only once', () => {
    for (const status of ['provider_outage', 'isolated_sandbox'] as const) {
      const outage: WorkerStopCause = { kind: 'infra_outage', status }
      const h = harness()
      const a = h.post('a')
      h.spawn('w2', a)
      h.stop('w2', outage)
      assert.deepEqual(h.queue(), [a])
      // Another session's claim in between is no Prover: the retry is still due after it.
      h.ok('w5', 'claim', String(a))
      h.stop('w5', outage)
      assert.deepEqual(h.queue(), [a])
      assert.equal(h.spawn('w3', a), 'claimed')
      h.stop('w3', outage)
      assert.deepEqual([h.leads.openRows().length, h.queue()], [1, []])
    }
  })

  it('a Prover that stopped for any other cause is never replaced', () => {
    const causes: readonly WorkerStopCause[] = [
      { kind: 'session_ended', status: 'empty_response' },
      { kind: 'stopped_by_root' },
      { kind: 'run_stopped', status: 'aborted' },
      { kind: 'worker_error', status: 'unexpected' },
      { kind: 'worker_error', status: 'launch_failed' },
    ]
    for (const cause of causes) {
      const h = harness()
      h.spawn('w2', h.post('a'))
      h.stop('w2', cause)
      assert.deepEqual([h.leads.openRows().length, h.queue()], [1, []], cause.kind)
    }
  })

  it('a lead that closes cancels its waiting retry, or the retry running on it', () => {
    const outage: WorkerStopCause = { kind: 'infra_outage', status: 'provider_outage' }
    for (const running of [false, true]) {
      const h = harness()
      const a = h.post('a')
      h.spawn('w2', a)
      h.stop('w2', outage)
      if (running) h.spawn('w3', a)
      h.confirm('w9')
      assert.deepEqual(
        h.cancelled.map(c => (c.kind === 'active' ? c.workerId : c.kind)),
        [running ? 'w3' : 'queued'],
      )
      assert.deepEqual(h.queue(), [])
    }
  })

  it("a lead another worker pulled leaves the queue, and is back in it when that worker's claim reopens", () => {
    const h = harness()
    const a = h.post('a')
    h.ok('w5', 'claim', String(a))
    assert.deepEqual(h.queue(), [])
    h.stop('w5')
    assert.deepEqual(h.queue(), [a])
  })
})

describe('a host wire fact never gets a Prover', () => {
  const TEN = Array.from({ length: 10 }, (_, i) => i)

  it('10 wire facts stay readable and queue nothing; a session-authored lead beside them queues once', () => {
    const h = harness()
    for (const n of TEN) h.wireFact(n)
    assert.deepEqual(h.queue(), [])
    assert.deepEqual(
      h.leads.openRows().map(r => r.origin),
      TEN.map(() => ({ kind: 'wire_fact', anomaly: 'principal_split' })),
    )
    assert.equal(h.ok('w1', 'leads').match(/\[wire_fact principal_split\]/g)?.length, 10)
    const own = h.post('the read skips the owner check')
    assert.deepEqual(h.queue(), [own])
    assert.equal(h.spawn('w2', own), 'claimed')
  })

  /** The production dispatcher over the harness board, with free slots; `launched` lists the sessions it started. */
  function dispatcher(h: ReturnType<typeof harness>) {
    const launched: string[] = []
    let ids = 1
    const queue = new WorkerDispatchQueue({
      board: h.board,
      host: {
        launch: spec => void launched.push(spec.workerId),
        stopWorker: () => assert.fail('nothing to stop'),
        activeChildren: () => launched.length,
        activeModes: () => ({ finder: 0, prover: launched.length }),
        counter: () => {},
      },
      leadPacket: () => null,
      readWire: h.host.readWire,
      nextWorkerId: () => `w${++ids}`,
      liveMaxChildren: () => ({ maxChildren: 20, bound: 'topology' }),
      admitting: () => true,
    })
    return { launched, drain: () => queue.drain() }
  }

  it('dispatching 10 wire facts beside 2 session-authored leads starts 2 Provers and trips no contract', () => {
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    withContractScope(scope, () => {
      const h = harness()
      for (const n of TEN) h.wireFact(n)
      const own = [h.post('no owner check'), h.post('prefill param')]
      const d = dispatcher(h)
      d.drain()
      assert.equal(d.launched.length, own.length)
      const claimed = h.leads.rows().filter(r => r.state.kind === 'claimed')
      assert.deepEqual(
        claimed.map(r => r.lead.seq),
        own,
      )
    })
    scope.assertClean()
  })

  /** `run` puts wire fact #1 on the Prover path: the contract trips once, and no session holds the lead after it. */
  function assertWireLeadTrips(h: ReturnType<typeof harness>, run: () => unknown): void {
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    withContractScope(scope, () => assert.throws(run, ContractViolationError))
    assert.deepEqual(
      scope.trips().map(t => [t.first.id, t.first.severity, t.first.facts, t.count]),
      [
        [
          'engine.swarm.wire_lead_in_prover_queue',
          'hard_abort',
          { seq: 1, anomaly: { kind: 'token', token: 'principal_split' } },
          1,
        ],
      ],
    )
    assert.equal(h.leads.rows()[0]!.state.kind, 'open')
  }

  it('claiming a wire fact for a spawn trips the contract', () => {
    const h = harness()
    h.wireFact(0)
    assertWireLeadTrips(h, () => h.spawn('w2', 1))
  })

  it('a queue that lets a wire fact through trips the contract before any session starts', () => {
    const h = harness()
    h.wireFact(0)
    h.leads.proverQueue = () => h.leads.openRows() as ReturnType<typeof h.leads.proverQueue>
    const d = dispatcher(h)
    assertWireLeadTrips(h, d.drain)
    assert.deepEqual(d.launched, [])
  })

  it('a wire fact a worker claimed and gave back is open again, still unqueued', () => {
    const h = harness()
    h.wireFact(0)
    h.ok('w5', 'claim', '1')
    h.stop('w5')
    assert.deepEqual([h.leads.openRows().length, h.queue()], [1, []])
  })

  it('a wire fact that closes cancels no Prover', () => {
    const h = harness()
    h.post('fact')
    h.leads.bindWireFact(1, 'multi_persona_write')
    h.confirm('w9')
    assert.equal(h.leads.rows()[0]!.state.kind, 'settled_confirmed')
    assert.deepEqual(h.cancelled, [])
  })
})

describe('attach moves the Prover slot in place', () => {
  for (const attacher of ['w2', 'w1'])
    it(`a claimed lead attached by ${attacher} stays with its Prover at every board event`, () => {
      const h = harness()
      const a = h.post('body is stored raw', null)
      h.spawn('w2', a)
      const seen: number[][] = []
      h.board.listen(() => void seen.push(h.queue()))
      assert.match(h.ok(attacher, 'attach', String(a), ...ATTACH), /\(claimed by w2\)$/)
      assert.ok(seen.length > 0)
      assert.ok(seen.every(q => q.length === 0))
      assert.deepEqual([h.queue(), h.cancelled], [[], []])
      const routed = h.leads.rows()[1]!.lead.seq
      assert.equal(h.spawn('w3', routed), 'refused')
      // The moved slot is still the Prover's: closing the routed lead cancels it.
      h.confirm('w9')
      assert.deepEqual(
        h.cancelled.map(c => [c.kind, c.seq, c.closedBy]),
        [['active', routed, 'w9']],
      )
    })

  it('a queued lead stays one queue entry, also while the routed post is being delivered', () => {
    const h = harness()
    const a = h.post('body is stored raw', null)
    const seen: number[][] = []
    h.board.listen(() => void seen.push(h.queue()))
    h.ok('w1', 'attach', String(a), ...ATTACH)
    const routed = h.leads.rows()[1]!.lead.seq
    assert.deepEqual([seen, h.queue()], [[[routed]], [routed]])
    assert.deepEqual(h.cancelled, [])
  })

  it('a lead whose Prover is gone does not queue another one through attach', () => {
    const h = harness()
    const a = h.post('body is stored raw', null)
    h.spawn('w2', a)
    h.stop('w2')
    h.ok('w1', 'attach', String(a), ...ATTACH)
    assert.deepEqual([h.leads.openRows().length, h.queue()], [1, []])
  })

  it('an identical earlier routed lead takes the claim over, or keeps its own Prover and cancels this one', () => {
    for (const taken of [false, true]) {
      const h = harness()
      const unrouted = h.post('same text', null)
      h.ok('w1', 'lead', 'src', ...ATTACH, 'same text')
      const routed = h.leads.rows()[1]!.lead.seq
      h.spawn('w2', unrouted)
      if (taken) h.spawn('w3', routed)
      const holder = taken ? 'w3' : 'w2'
      assert.match(
        h.ok('w2', 'attach', String(unrouted), ...ATTACH),
        new RegExp(`claimed by ${holder}`),
      )
      assert.deepEqual(h.queue(), [])
      const active = { kind: 'active', workerId: 'w2', seq: unrouted, closedBy: 'w2' }
      assert.deepEqual(h.cancelled, taken ? [{ ...active, reason: `routed as #${routed}` }] : [])
    }
  })
})

describe('closing a lead cancels its Prover', () => {
  it('a confirmation cancels the queued and the running Prover of every lead it settles, once', () => {
    const h = harness()
    const [a, b] = [h.post('a'), h.post('b')]
    h.spawn('w2', a)
    h.confirm('w9')
    const fact = { closedBy: 'w9', reason: `confirmed ${ORACLE} (receipt rcpt-1)` }
    assert.deepEqual(h.cancelled, [
      { kind: 'active', workerId: 'w2', seq: a, ...fact },
      { kind: 'queued', seq: b, ...fact },
    ])
    assert.deepEqual(h.queue(), [])
    h.stop('w2')
    assert.equal(h.cancelled.length, 2)
  })

  it('an acquittal cancels the queued Prover, and names the running one as its own closer', () => {
    const h = harness()
    const [a, b] = [h.post('a'), h.post('b')]
    h.ok('w5', 'claim', String(a))
    h.acquit('w5', a)
    h.spawn('w2', b)
    h.acquit('w2', b)
    assert.deepEqual(h.cancelled, [
      { kind: 'queued', seq: a, closedBy: 'w5', reason: 'acquitted by w5 (wire)' },
      {
        kind: 'active',
        workerId: 'w2',
        seq: b,
        closedBy: 'w2',
        reason: 'acquitted by w2 (wire)',
      },
    ])
  })

  it('a listener that stops the Prover inside the callback sees final state', () => {
    const h = harness()
    const [a, b] = [h.post('a'), h.post('b')]
    h.spawn('w2', a)
    h.leads.onProverCancelled(c => {
      assert.ok(!h.queue().includes(c.seq))
      if (c.kind === 'active') h.stop(c.workerId)
    })
    h.confirm('w9')
    const kinds = h.leads.rows().map(r => [r.lead.seq, r.state.kind])
    assert.deepEqual(kinds, [
      [a, 'settled_confirmed'],
      [b, 'settled_confirmed'],
    ])
  })
})
