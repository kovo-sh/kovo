/**
 * A claimed lead holds no row of the open work, however it spells its route (Rung 1, hermetic, `$0`): the real board,
 * command, surface adapter and source sink. Each operation it names or sits beside stays listed and claimable.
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
  return { open: inState('open'), run }
}

describe('a claimed lead locks no operation', () => {
  const ITEM = 'GET /orders/:id'
  const EXPORT = 'GET /orders/export'
  const BARE = 'POST /orders/:id'
  const APPROVE = 'POST /orders/:id?command=approve'
  const CANCEL = 'POST /orders/:id?command=cancel'
  const OTHER = 'POST /orders/export?command=approve'
  const READS = [ITEM, EXPORT]
  const WRITES = [BARE, APPROVE, CANCEL, OTHER]

  for (const [what, route, declared] of [
    ['a template', 'GET /orders/{id}', READS],
    ['a literal', EXPORT, READS],
    ['a numeric id', 'GET /orders/42', READS],
    ['a uuid', 'GET /orders/3f2b8c1e-9d4a-4c6b-8e7f-1a2b3c4d5e6f', READS],
    ['an opaque id', 'GET /orders/ord_9fK2mQ7xLp4TzR8w', READS],
    ['one REST action', APPROVE, WRITES],
    ['one REST action of a concrete id', 'POST /orders/42?command=approve', WRITES],
    ['a bare path', 'POST /orders/7', WRITES],
  ] as const)
    it(`named by ${what}: every row stays open, and another worker can claim each`, t => {
      const s = openBesideClaim(t, route, declared)
      assert.deepEqual(s.open, [...declared].toSorted())
      for (const op of declared) {
        const claimed = s.run('w2', 'claim', `${op} @${ORIGIN}`)
        assert.equal(claimed.exitCode, 0, claimed.text)
      }
      assert.match(s.run('w2', 'claim', '1').text, /claimed by w1/, 'the lead is still its own')
    })
})
