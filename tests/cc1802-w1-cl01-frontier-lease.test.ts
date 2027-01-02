/**
 * A worker is on one row of the open work at a time, and `kovo-board open` shows every row with its holder (Rung 1,
 * hermetic, `$0`): the real board, command, surface adapter and source sink.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { boardLeadHost, factBoundBoard, FINISHED } from './helpers/swarm-board-test-factory.ts'

const ORIGIN = 'http://app-a.test'
const A = 'DELETE /orders/:id'
const B = 'POST /invoices'
const PAY = 'mutation pay'

function harness(t: TestContext) {
  const { board, counters } = factBoundBoard()
  const adapter = new RunSurfaceAdapter({
    target: ORIGIN,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'ada', authenticated: true }],
    onAnomaly: () => {},
  })
  const dirs = [storeScratchDir('kovo-cl01-repo-'), storeScratchDir('kovo-cl01-plane-')] as const
  t.after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot: dirs[0],
    plane: { hostDir: dirs[1], mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  adapter.declareSource(
    [A, B].map(op => ({ method: op.split(' ')[0]!, pathTemplate: op.split(' ')[1]! })),
  )
  adapter.seedDeclaredGraphql([
    {
      ...{ opType: 'mutation', field: 'pay', args: [], line: 1 },
      ...{ declaringFile: 'schema.graphql' as never, schemaGroup: 'sdl-1' as never },
    },
  ])
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
  const ok = (workerId: string, ...argv: string[]): string => {
    const out = run(workerId, ...argv)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  }
  const refused = (workerId: string, ...argv: string[]): string => {
    const out = run(workerId, ...argv)
    assert.equal(out.exitCode, 2, out.text)
    return out.text
  }
  /** The state `workerId` reads on each row, by the row's name without its origin or file. */
  const states = (workerId: string): Record<string, string> =>
    Object.fromEntries(
      ok(workerId, 'open')
        .split('\n')
        .map(line => line.split('\t'))
        .map(([, name = '', state = '']) => [name.replace(/ [@(].*$/, ''), state]),
    )
  return { board, counters, run, ok, refused, states }
}

describe('a worker that moves on gives its last row back', () => {
  it('A is open to the next worker as soon as its holder claims B', t => {
    const h = harness(t)
    h.ok('w1', 'claim', A)
    assert.match(h.ok('w1', 'claim', B), /\nreleased DELETE \/orders\/:id @\S+: you hold one row/)
    assert.deepEqual(h.states('w2'), { [A]: 'open', [B]: 'held_by:w1', [PAY]: 'open' })
    h.ok('w2', 'claim', A)
    assert.deepEqual(h.states('w1'), { [A]: 'held_by:w2', [B]: 'held_by_you', [PAY]: 'open' })
    assert.equal(h.counters.get('board.frontier_claim_released'), 1)
  })

  it('an operation and a GraphQL field count as one row', t => {
    const h = harness(t)
    h.ok('w1', 'claim', A)
    h.ok('w1', 'claim', PAY)
    assert.deepEqual(h.states('w2'), { [A]: 'open', [B]: 'open', [PAY]: 'held_by:w1' })
  })

  it('16 workers racing for the row given back: exactly one gets it', async t => {
    const h = harness(t)
    h.ok('w1', 'claim', A)
    h.ok('w1', 'claim', B)
    const outs = await Promise.all(
      Array.from({ length: 16 }, async (_, i) => {
        await Promise.resolve()
        return h.run(`w${i + 2}`, 'claim', A).exitCode
      }),
    )
    assert.equal(outs.filter(code => code === 0).length, 1)
    assert.equal(h.counters.get('board.frontier_claim_contended'), 15)
  })
})

describe('a lead claimed on a row', () => {
  it('leaves the row to 16 racing workers: exactly one gets it, and the lead stays with its holder', async t => {
    const h = harness(t)
    h.ok('w1', 'lead', 'src', '--route', A, 'no owner check')
    h.ok('w1', 'claim', '1')
    const workers = Array.from({ length: 16 }, (_, i) => `w${i + 2}`)
    const outs = await Promise.all(
      workers.map(async worker => {
        await Promise.resolve()
        return { worker, exitCode: h.run(worker, 'claim', A).exitCode }
      }),
    )
    const winners = outs.filter(o => o.exitCode === 0).map(o => o.worker)
    assert.equal(winners.length, 1)
    assert.deepEqual(
      h.board.leads.frontierLeases().map(l => l.workerId),
      winners,
    )
    assert.equal(h.counters.get('board.frontier_claim_contended'), 15)
    assert.equal(h.states('w1')[A], `held_by:${winners[0]}`)
    assert.match(h.refused(winners[0]!, 'claim', '1'), /claimed by w1/)
  })
})

describe('a held row stays held', () => {
  it('while its holder re-claims it, or is refused another row', t => {
    const h = harness(t)
    h.ok('w1', 'claim', A)
    assert.doesNotMatch(h.ok('w1', 'claim', A), /released/)
    h.ok('w2', 'claim', B)
    assert.match(h.refused('w1', 'claim', B), / is claimed by w2$/)
    assert.match(h.refused('w2', 'claim', A), / is claimed by w1$/)
    assert.deepEqual(h.states('w3'), { [A]: 'held_by:w1', [B]: 'held_by:w2', [PAY]: 'open' })
    assert.equal(h.counters.get('board.frontier_claim_released') ?? 0, 0)
  })

  it('by its own worker alone: a lead claimed on it holds no row, and claiming rows never gives the lead back', t => {
    const h = harness(t)
    h.ok('w1', 'lead', 'src', '--route', A, 'no owner check')
    h.ok('w1', 'claim', '1')
    h.ok('w1', 'claim', A)
    h.ok('w1', 'claim', B)
    assert.deepEqual(h.states('w2'), { [A]: 'open', [B]: 'held_by:w1', [PAY]: 'open' })
    h.ok('w2', 'claim', A)
    assert.deepEqual(h.states('w1'), { [A]: 'held_by:w2', [B]: 'held_by_you', [PAY]: 'open' })
    assert.match(h.refused('w2', 'claim', '1'), /claimed by w1/)
  })
})

describe('kovo-board release on a row', () => {
  it('opens it for everyone, and only its holder can', t => {
    const h = harness(t)
    for (const name of [A, PAY]) {
      h.ok('w1', 'claim', name)
      assert.match(h.refused('w2', 'release', name), / is claimed by w1: only the worker holding/)
      assert.match(h.ok('w1', 'release', name), /^released .*: it is open again$/)
      assert.match(h.refused('w1', 'release', name), / is open: only the worker holding/)
      assert.equal(h.states('w2')[name], 'open')
    }
  })

  it('leaves a lead on the same operation claimed, and the row open', t => {
    const h = harness(t)
    h.ok('w1', 'lead', 'src', '--route', A, 'no owner check')
    h.ok('w1', 'claim', '1')
    assert.match(h.refused('w1', 'release', A), / is open: only the worker holding/)
    h.ok('w1', 'claim', A)
    assert.match(h.ok('w1', 'release', A), /^released .*: it is open again$/)
    assert.equal(h.states('w2')[A], 'open')
    assert.match(h.refused('w2', 'claim', '1'), /claimed by w1/)
    h.ok('w1', 'release', '1')
    h.ok('w2', 'claim', '1')
  })

  it('a stopped worker needs none: its row is open again', t => {
    const h = harness(t)
    h.ok('w1', 'claim', A)
    h.board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    assert.equal(h.states('w2')[A], 'open')
  })
})
