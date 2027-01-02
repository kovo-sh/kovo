/**
 * Every row of `kovo-board open` prints a name of its own that `kovo-board claim` takes back, declared query variants of
 * one path included (Rung 1, hermetic, `$0`): the real board, command, source sink, surface adapter and ledger.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const A = 'http://app-a.test'
const BARE = 'POST /orders/:id'
const APPROVE = `${BARE}?command=approve`
const CANCEL = `${BARE}?command=cancel`
const BY_SOURCE = 'GET /items/new?source_id'
const BY_TEMPLATE = 'GET /items/new?template_id'

function harness(t: TestContext, ...ops: string[]) {
  const tmp = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-board-variant-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const { board } = factBoundBoard()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'ada', authenticated: true }],
    onAnomaly: () => {},
  })
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot: tmp(),
    plane: { hostDir: tmp(), mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  adapter.declareSource(
    ops.map(op => ({ method: op.split(' ')[0]!, pathTemplate: op.split(' ')[1]! })),
  )
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
  /** The names `workerId` reads in `kovo-board open` on the rows in `state`. */
  const names = (workerId: string, state = 'open'): string[] =>
    run(workerId, 'open')
      .text.split('\n')
      .map(l => l.split('\t'))
      .flatMap(([kind, name, held]) => (kind === 'OP' && held === state ? [name!] : []))
  return { adapter, run, names }
}

const at = (...ops: string[]): string[] => ops.map(op => `${op} @${A}`)

describe('the open rows of one path', () => {
  it('each print their own name, and each name claims only its own row', t => {
    // Reads and unsent writes take turns.
    const ops = [BY_SOURCE, APPROVE, BY_TEMPLATE, CANCEL, BARE]
    const h = harness(t, ...ops)
    assert.deepEqual(h.names('w0'), at(...ops))
    for (const [i, name] of at(...ops).entries()) {
      const out = h.run(`w${i + 1}`, 'claim', name)
      assert.equal(out.exitCode, 0, out.text)
      assert.ok(out.text.startsWith(`claimed ${name} observed_wire=`), out.text)
      assert.deepEqual(h.names('w0'), at(...ops.slice(i + 1)))
      assert.deepEqual(h.names('w0', `held_by:w${i + 1}`), [name])
      assert.match(h.run('w0', 'claim', name).text, new RegExp(` is claimed by w${i + 1}$`))
    }
  })

  it('a variant is claimed without its origin and in its source spelling', t => {
    const h = harness(t, APPROVE, CANCEL)
    const out = h.run('w1', 'claim', 'POST /orders/{orderId}?command=cancel')
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(h.names('w2'), at(APPROVE))
    assert.deepEqual(h.names('w2', 'held_by:w1'), at(CANCEL))
  })

  it('a bare path names its one open variant, or is refused with names that differ', t => {
    const one = harness(t, APPROVE)
    assert.match(
      one.run('w1', 'claim', BARE).text,
      /^claimed POST \/orders\/:id\?command=approve @/,
    )
    const two = harness(t, APPROVE, CANCEL)
    const refusal = two.run('w1', 'claim', BARE)
    assert.equal(refusal.exitCode, 2)
    assert.ok(refusal.text.endsWith(`name one: ${at(APPROVE, CANCEL).join('; ')}`), refusal.text)
  })

  it('a variant no row holds never claims its sibling or the bare path', t => {
    const h = harness(t, APPROVE, BARE)
    assert.match(h.run('w1', 'claim', CANCEL).text, /is no row of kovo-board open/)
    assert.deepEqual(h.names('w2'), at(APPROVE, BARE))
  })

  it('an Allow header adds no row for a method an open variant already names', t => {
    const h = harness(t, 'POST /orders?action=import')
    const hop = { url: `${A}/orders`, persona: 'ada', exchangeId: 'x1', method: 'OPTIONS' }
    h.adapter.recordHop(tappedHop({ ...hop, status: 204, allow: 'POST, PUT' }))
    const writes = h.names('w1').filter(name => !name.startsWith('OPTIONS '))
    assert.deepEqual(writes, at('POST /orders?action=import', 'PUT /orders'))
  })
})
