/**
 * What a `kovo-board fact` rests on (Rung 1, `$0`). Two workers drive the production `kovo-board` command, source sink,
 * surface ledger and board over a real checkout and a real `/kovo-shared` directory; no Kovo seam is mocked.
 *   (a) `--basis wire` holds only for exchanges the host recorded, each on the operation the fact names;
 *   (b) `--basis source_only` is labelled an untested source hypothesis and leaves its operation open to the other worker;
 *   (c) a fact naming no basis, or a contradictory one, is refused and nothing is posted.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SHARED_FACTS_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SharedFactMirror } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  buildBoardVaultScrubber,
  renderSwarmBoardEvent,
  SwarmBoard,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tapExchanges, tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost } from './helpers/swarm-board-test-factory.ts'

const TARGET = 'http://app-a.test'
const CLOSE = 'POST /api/reports/:id/close'
const SOURCE_ONLY = ['--basis', 'source_only'] as const
const wire = (...ids: string[]) => ['--basis', 'wire', ...ids.flatMap(id => ['--exchange', id])]

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cy-s2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'src'))
  writeFileSync(join(dir, 'src/reports.ts'), "router.post('/api/reports/:id/close', close)\n")
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const counters = new Map<string, number>()
  const board = new SwarmBoard()
  const mirror = new SharedFactMirror(() => [])
  mirror.bindPlane(plane)
  board.bindFactPlane({
    scrubber: buildBoardVaultScrubber(() => []),
    count: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    mirror: fact => mirror.append(fact),
  })
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: () => {},
    personas: ['olga', 'mia'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot: dir, plane, routeLedger, spillRouteCoverage: () => {} })
  const host = boardLeadHost({ repoRoot: () => dir })
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
  const factsFile = join(plane.hostDir, SHARED_FACTS_FILE)
  return {
    ...{ board, counters, routeLedger },
    ok: (workerId: string, ...argv: string[]): string => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    refused: (reason: RegExp, ...argv: string[]): void => {
      const head = board.head
      const out = run('w1', 'fact', ...argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
      assert.match(out.text, /nothing was posted$/)
      assert.equal(board.head, head)
    },
    /** One explore round of `w1`, recorded as the seam records it. */
    explore: (exchangeId: string, op: string, status: number): void => {
      const [method = '', path = ''] = op.split(' ')
      const exchange: ExploreScriptExchange = {
        ...{ exchangeId, persona: 'mia', method, path, status },
        universe: { kind: 'canonical' as const },
        ...{ bytes: 2, preview: '{}', bodyDigest: 'sha256:0', foreignCanaryHits: [] },
      }
      routeLedger.foldExplore({
        ...{ workerId: 'w1', roundId: 'r1', personaCount: 2, plane: plane.hostDir },
        exchanges: tapExchanges(routeLedger, TARGET, [exchange]),
      })
    },
    /** What `w2` is shown of the board. */
    shownToW2: () => board.readScopedDeltaFor('w2', 0).events.map(renderSwarmBoardEvent),
    onDisk: (): { basis: unknown; text: string }[] =>
      existsSync(factsFile)
        ? readFileSync(factsFile, 'utf8')
            .trimEnd()
            .split('\n')
            .map(line => JSON.parse(line) as { basis: unknown; text: string })
        : [],
  }
}

describe('(a) a wire fact cites exchanges the host recorded', () => {
  it('refuses an unknown exchange and one of another route, method or origin', t => {
    const h = harness(t)
    h.explore('e1', 'POST /api/reports/7/close', 403)
    const scoped = ['--route', CLOSE]
    h.refused(/recorded no exchange 'e9'/, ...scoped, ...wire('e9'), 'members are refused')
    h.refused(/recorded no exchange 'e9'/, ...wire('e9'), 'members are refused')
    h.refused(/recorded no exchange 'e9'/, ...scoped, ...wire('e1', 'e9'), 'members are refused')
    const elsewhere = /exchange 'e1' was sent to POST \/api\/reports\/\S+\/close on http:\/\/app-a/
    h.refused(elsewhere, '--route', 'GET /api/reports/:id', ...wire('e1'), 'x')
    h.refused(elsewhere, '--route', 'GET /api/reports/:id/close', ...wire('e1'), 'x')
    assert.deepEqual(h.onDisk(), [])
    assert.equal(h.counters.get('board.fact_basis_refused'), 5)
    assert.equal(h.counters.get('board.fact_posted'), undefined)
  })

  it('takes a recorded exchange of its route, of an explore or a proof round', t => {
    const h = harness(t)
    h.explore('e1', 'POST /api/reports/7/close', 403)
    h.routeLedger.recordHop(
      tappedHop({
        ...{ url: `${TARGET}/api/reports/8/close`, method: 'POST', persona: 'mia' },
        ...{ status: 403, exchangeId: 'e2', round: 1 },
      }),
    )
    const out = h.ok('w1', 'fact', ...wire('e1', 'e2', 'e1'), '--route', CLOSE, 'mia is refused')
    assert.match(out, /^posted fact #1 .*scoped to \[POST \/api\/reports\/:id\/close\]$/)
    h.ok('w1', 'fact', ...wire('e1'), 'refusals are 403')
    assert.deepEqual(h.shownToW2(), [
      `#1 fact (w1) [${CLOSE}] [wire-observed: e1, e2] mia is refused`,
      '#2 fact (w1) [wire-observed: e1] refusals are 403',
    ])
    assert.deepEqual(h.onDisk()[0]?.basis, { kind: 'wire', exchangeIds: ['e1', 'e2'] })
  })
})

describe('(b) a source_only fact is an untested hypothesis', () => {
  it('is labelled so everywhere and leaves its operation open to the second worker', t => {
    const h = harness(t)
    h.ok('w1', 'route', 'POST', '/api/reports/:id/close', '--at', 'src/reports.ts:1')
    const open = h.ok('w2', 'open')
    assert.match(open, /POST \/api\/reports\/:id\/close @\S+\topen\t/)
    h.ok('w1', 'fact', '--route', CLOSE, ...SOURCE_ONLY, 'the owner check looks safe')
    assert.deepEqual(h.shownToW2(), [
      `#1 fact (w1) [${CLOSE}] [untested source hypothesis] the owner check looks safe`,
    ])
    assert.deepEqual(h.onDisk()[0]?.basis, { kind: 'source_only' })
    assert.equal(h.ok('w2', 'open'), open, 'the open work is as it was')
    assert.match(h.ok('w2', 'claim', CLOSE), /^claimed POST /)
  })

  it('can be posted again once the wire shows it, but never twice on one kind of basis', t => {
    const h = harness(t)
    const words = ['--route', CLOSE, 'mia is refused'] as const
    h.ok('w1', 'fact', ...SOURCE_ONLY, ...words)
    assert.match(h.ok('w2', 'fact', ...SOURCE_ONLY, ...words), /already on the board/)
    h.explore('e1', 'POST /api/reports/7/close', 403)
    assert.match(h.ok('w1', 'fact', ...wire('e1'), ...words), /^posted fact #2/)
    assert.deepEqual(
      h.onDisk().map(f => f.basis),
      [{ kind: 'source_only' }, { kind: 'wire', exchangeIds: ['e1'] }],
    )
  })
})

it('(c) a fact names exactly one basis, before its text', t => {
  const h = harness(t)
  h.explore('e1', 'GET /api/reports/7', 200)
  h.refused(/missing --basis: write --basis wire --exchange <id>/, 'ids are uuids')
  h.refused(/missing --basis/, 'ids are uuids', ...wire('e1'))
  h.refused(/--basis wire needs --exchange/, '--basis', 'wire', 'ids are uuids')
  h.refused(/--basis 'source' is no basis/, '--basis', 'source', 'ids are uuids')
  h.refused(/duplicate --basis/, ...SOURCE_ONLY, ...wire('e1'), 'ids are uuids')
  h.refused(/source_only takes no --exchange/, ...SOURCE_ONLY, '--exchange', 'e1', 'ids are uuids')
  assert.deepEqual(h.onDisk(), [])
})
