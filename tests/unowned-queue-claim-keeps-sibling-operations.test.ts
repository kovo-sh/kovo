/**
 * A claimed lead holds only its own operation of the open work (Rung 1, hermetic, `$0`): the real board, command,
 * surface adapter and source sink. A sibling operation the claim does not name stays listed and claimable.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ORIGIN = 'http://app-a.test'

/** What `w2` still sees open once `w1` claimed a lead on `route`, over the `declared` operations. */
function openBesideClaim(t: TestContext, route: string, declared: readonly string[]) {
  const { board } = factBoundBoard()
  const adapter = new RunSurfaceAdapter({
    target: ORIGIN,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'ada', authenticated: true }],
    onAnomaly: () => {},
  })
  const [repoRoot, hostDir] = [
    storeScratchDir('kovo-sibling-repo-'),
    storeScratchDir('kovo-sibling-plane-'),
  ]
  t.after(() => [repoRoot, hostDir].forEach(d => rmSync(d, { recursive: true, force: true })))
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot,
    plane: { hostDir, mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  adapter.declareSource(
    declared.map(op => ({ method: op.split(' ')[0]!, pathTemplate: op.split(' ')[1]! })),
  )
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
  const inState = (wanted: string) =>
    run('w2', 'open')
      .text.split('\n')
      .flatMap(line => {
        const [kind, name = '', state] = line.split('\t')
        return kind === 'OP' && state === wanted ? [name.replace(` @${ORIGIN}`, '')] : []
      })
      .toSorted()
  assert.deepEqual(
    inState('open'),
    [...declared].toSorted(),
    'every declared operation starts open',
  )
  const posted = run('w1', 'lead', 'src', '--route', route, 'no owner check')
  assert.equal(posted.exitCode, 0, posted.text)
  assert.equal(run('w1', 'claim', '1').exitCode, 0)
  const open = inState('open')
  const rest = declared.filter(op => !open.includes(op)).toSorted()
  assert.deepEqual(inState('held_by:w1'), rest, 'every other row is listed with its holder')
  return { open, run }
}

describe('a claimed lead beside sibling operations', () => {
  const ITEM = 'GET /orders/:id'
  const EXPORT = 'GET /orders/export'
  const APPROVE = 'POST /orders/:id?command=approve'
  const CANCEL = 'POST /orders/:id?command=cancel'

  it('a template claim keeps the literal sibling open, and it can be claimed', t => {
    const s = openBesideClaim(t, 'GET /orders/{id}', [ITEM, EXPORT])
    assert.deepEqual(s.open, [EXPORT])
    const claimed = s.run('w2', 'claim', EXPORT)
    assert.equal(claimed.exitCode, 0, claimed.text)
    assert.match(s.run('w2', 'claim', ITEM).text, / is claimed by w1$/)
  })

  it('a literal claim keeps the template sibling open', t => {
    assert.deepEqual(openBesideClaim(t, EXPORT, [ITEM, EXPORT]).open, [ITEM])
  })

  it('a claim on one REST action keeps the other action and the bare path open', t => {
    const bare = 'POST /orders/:id'
    for (const route of [APPROVE, 'POST /orders/42?command=approve'])
      assert.deepEqual(
        openBesideClaim(t, route, [bare, APPROVE, CANCEL]).open,
        [bare, CANCEL],
        route,
      )
  })

  it('a concrete id, numeric or opaque, still takes its template row out', t => {
    for (const id of [
      '42',
      '{orderId}',
      '3f2b8c1e-9d4a-4c6b-8e7f-1a2b3c4d5e6f',
      'ord_9fK2mQ7xLp4TzR8w',
    ])
      assert.deepEqual(openBesideClaim(t, `GET /orders/${id}`, [ITEM, EXPORT]).open, [EXPORT], id)
  })

  it('a bare-path claim still covers every action on that path, and no other path', t => {
    const other = 'POST /orders/export?command=approve'
    assert.deepEqual(openBesideClaim(t, 'POST /orders/7', [APPROVE, CANCEL, other]).open, [other])
  })
})
