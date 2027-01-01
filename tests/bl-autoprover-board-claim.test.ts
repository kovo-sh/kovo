/**
 * A lead's claim is the only thing that takes it off the open list: one holder at a time, given back whole when the
 * holder stops for any cause, moved in place through `kovo-board attach`, and closed by a confirmation or an acquittal.
 * The board keeps no prover slot and starts nobody. Real board, real `kovo-board` verbs.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  leadWireAnswerOf,
  type LeadWireRow,
} from '../src/server/engine/coding-swarm/lead-wire-answer.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import type { WorkerStopCause } from '../src/server/engine/coding-swarm/worker-stop-cause.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { FINISHED, boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ORIGIN = toCanonicalOrigin('http://app-a.test')!
const ROUTE = operationKey('POST /api/notes')
const ORACLE = 'cross_tenant_write'
const REFUSED = {
  universe: { kind: 'canonical' },
  answer: leadWireAnswerOf(403),
  attestedOwners: [],
} as const
const ATTACH = ['--route', ROUTE, '--oracle', ORACLE]

function harness() {
  const { board } = factBoundBoard()
  const { leads } = board
  const rows: LeadWireRow[] = []
  const host = boardLeadHost({
    readWire: cursor => ({ rows: rows.slice(cursor), cursor: rows.length }),
  })
  const sources = new SourceRouteSink()
  const open = () => leads.openRows().map(r => r.lead.seq)
  const post = (text: string, route: typeof ROUTE | null = ROUTE): number =>
    board.postLead(
      'w1',
      'src',
      text,
      { kind: 'model_authored' },
      { origin: null, route, oracle: ORACLE },
    ).event.seq
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
  const ok = (workerId: string, ...argv: string[]) => {
    const out = run(workerId, ...argv)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  }
  const claim = (workerId: string, seq: number) => run(workerId, 'claim', String(seq)).exitCode
  const tryAcquit = (workerId: string, seq: number) => {
    rows.push({
      origin: ORIGIN,
      workerId,
      roundId: 'r1',
      op: ROUTE,
      path: null,
      persona: 'bob',
      ...REFUSED,
    })
    return run(workerId, 'acquit', String(seq), '--basis', 'wire', '--round', 'r1', 'refused')
  }
  const acquit = (workerId: string, seq: number) => {
    const out = tryAcquit(workerId, seq)
    assert.equal(out.exitCode, 0, out.text)
  }
  const confirm = (workerId: string) =>
    board.markConfirmed({
      ...{ kind: 'floor', workerId, oracle: ORACLE, receiptId: 'rcpt-1' },
      ...{ operationKey: ROUTE, origin: ORIGIN },
    })
  const stop = (workerId: string, cause: WorkerStopCause = FINISHED) =>
    board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause })
  const states = () =>
    leads.rows().map(({ state: s }) => (s.kind === 'claimed' ? `${s.kind} ${s.workerId}` : s.kind))
  return { board, leads, open, post, claim, ok, tryAcquit, acquit, confirm, stop, states }
}

describe('one claim per lead', () => {
  it('two leads on the same (origin, route, oracle) are two leads and two claims', () => {
    const h = harness()
    const [a, b] = [h.post('copy param'), h.post('prefill param')]
    assert.deepEqual(h.open(), [a, b])
    assert.equal(h.claim('w1', a), 0)
    assert.deepEqual(h.open(), [b])
    assert.equal(h.claim('w3', a), 2, 'a held lead is refused')
    assert.equal(h.claim('w3', b), 0)
    assert.deepEqual(h.states(), ['claimed w1', 'claimed w3'])
  })

  it('whatever stopped its holder, the lead reopens with no memory of it, every time', () => {
    const causes: readonly WorkerStopCause[] = [
      FINISHED,
      { kind: 'session_ended', status: 'empty_response' },
      { kind: 'stopped_by_root' },
      { kind: 'run_stopped', status: 'aborted' },
      { kind: 'infra_outage', status: 'provider_outage' },
      { kind: 'infra_outage', status: 'isolated_sandbox' },
      { kind: 'worker_error', status: 'unexpected' },
      { kind: 'worker_error', status: 'launch_failed' },
    ]
    const h = harness()
    const a = h.post('a')
    for (const [i, cause] of causes.entries()) {
      const id = `w${i + 1}`
      assert.equal(h.claim(id, a), 0, cause.kind)
      assert.deepEqual(h.open(), [])
      h.stop(id, cause)
      assert.deepEqual(h.open(), [a], cause.kind)
      const { state } = h.leads.rows()[0]!
      assert.deepEqual(state, { kind: 'open', openRevision: h.board.head })
    }
  })
})

describe('attach moves the claim in place', () => {
  for (const attacher of ['w2', 'w1'])
    it(`a claimed lead attached by ${attacher} stays with its holder at every board event`, () => {
      const h = harness()
      const a = h.post('body is stored raw', null)
      h.claim('w2', a)
      const seen: number[][] = []
      h.board.listen(() => void seen.push(h.open()))
      assert.match(h.ok(attacher, 'attach', String(a), ...ATTACH), /\(claimed by w2\)$/)
      assert.ok(seen.length > 0)
      assert.ok(seen.every(open => open.length === 0))
      const routed = h.leads.rows()[1]!.lead.seq
      assert.equal(h.claim('w3', routed), 2)
      assert.deepEqual(h.states(), ['routed', 'claimed w2'])
    })

  it('an open lead stays one open lead, also while the routed post is being delivered', () => {
    const h = harness()
    const a = h.post('body is stored raw', null)
    const seen: number[][] = []
    h.board.listen(() => void seen.push(h.open()))
    h.ok('w1', 'attach', String(a), ...ATTACH)
    const routed = h.leads.rows()[1]!.lead.seq
    assert.deepEqual([seen, h.open()], [[[routed]], [routed]])
  })

  it('an identical earlier routed lead takes the claim over, or keeps its own holder', () => {
    for (const taken of [false, true]) {
      const h = harness()
      const unrouted = h.post('same text', null)
      h.ok('w1', 'lead', 'src', ...ATTACH, 'same text')
      const routed = h.leads.rows()[1]!.lead.seq
      h.claim('w2', unrouted)
      if (taken) h.claim('w3', routed)
      const holder = taken ? 'w3' : 'w2'
      assert.match(
        h.ok('w2', 'attach', String(unrouted), ...ATTACH),
        new RegExp(`claimed by ${holder}`),
      )
      assert.deepEqual(h.states(), ['routed', `claimed ${holder}`])
    }
  })
})

describe('closing a lead', () => {
  it('a confirmation settles the open and the claimed lead it names, and a later stop reopens neither', () => {
    const h = harness()
    const [a] = [h.post('a'), h.post('b')]
    h.claim('w2', a!)
    h.confirm('w9')
    assert.deepEqual(h.states(), ['settled_confirmed', 'settled_confirmed'])
    h.stop('w2')
    assert.deepEqual(h.open(), [])
  })

  it('an acquittal closes only the lead its holder claimed', () => {
    const h = harness()
    const [a, b] = [h.post('a'), h.post('b')]
    h.claim('w5', a)
    h.acquit('w5', a)
    assert.deepEqual([h.states(), h.open()], [['acquitted', 'open'], [b]])
  })

  it('a denial acquits a lead with no oracle only when it names no input: the handler may never have read one', () => {
    const cases = [
      { flags: [], exitCode: 0, state: 'acquitted' },
      { flags: ['--param', 'body:template'], exitCode: 2, state: 'claimed w2' },
      {
        flags: ['--param', 'body:template', '--oracle', 'command_injection'],
        exitCode: 2,
        state: 'claimed w2',
      },
      {
        flags: ['--param', 'body:org_id', '--oracle', ORACLE],
        exitCode: 0,
        state: 'acquitted',
      },
    ]
    for (const { flags, exitCode, state } of cases) {
      const h = harness()
      h.ok('w1', 'lead', 'src', '--route', ROUTE, ...flags, 'the value reaches the renderer')
      const [seq] = h.open()
      assert.equal(h.claim('w2', seq!), 0)
      const out = h.tryAcquit('w2', seq!)
      assert.equal(out.exitCode, exitCode, `${flags.join(' ')}: ${out.text}`)
      assert.deepEqual(h.states(), [state])
      if (flags.length === 2) assert.match(out.text, /names input 'body:template' but no oracle/)
    }
  })
})
