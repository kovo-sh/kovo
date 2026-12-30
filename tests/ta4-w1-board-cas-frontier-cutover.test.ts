/**
 * One lease table over leads, operations and source directories, raw directory counts, a Root delta without repeats, and
 * the coalesced coverage spill (Rung 1, hermetic, `$0`): the real board, command, surface adapter, source sink, Tree-sitter
 * graph and engine; only the LLM and the target's answers are stood in for.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { namedSourcePathsOf } from '../src/server/engine/coding-swarm/named-source-paths.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  openingBoardEvents,
  unseenBoardEvents,
  type SwarmSessionRole,
} from '../src/server/engine/coding-swarm/root-session.ts'
import { RouteCoverageSpill } from '../src/server/engine/coding-swarm/route-coverage-spill.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  ROOT_ONLY_LEAD_AREA,
  UNANCHORED_LEAD,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import { stoppedWorkerHoldsNoClaim } from '../src/server/engine/coding-swarm/swarm-contracts.ts'
import type { WorkerStopCause } from '../src/server/engine/coding-swarm/worker-stop-cause.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { bash, runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { readyCodeGraph } from './helpers/ready-code-graph.ts'
import { EMPTY_COVERAGE, surfaceRow } from './helpers/root-surface-host.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard, FINISHED } from './helpers/swarm-board-test-factory.ts'

const A = 'http://app-a.test'
const FILES = ['src/api/a.ts', 'src/api/b.ts', 'src/api/c.ts', 'src/db/d.ts']
const OP = 'DELETE /orders/:id'
const WORKERS = Array.from({ length: 16 }, (_, i) => `w${i + 1}`)

const tmp = (t: TestContext): string => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ta4-w1-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function harness(t: TestContext) {
  const { board, counters } = factBoundBoard()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'ada', authenticated: true }],
    onAnomaly: () => {},
  })
  adapter.bindAllowedOrigins([A, A.replace('app-a', 'app-b')])
  adapter.bindCodeGraph(() => readyCodeGraph(FILES))
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot: tmp(t),
    plane: { hostDir: tmp(t), mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  let seq = 0
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
  return {
    board,
    counters,
    adapter,
    sources,
    run,
    declare: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => ({ method: op.split(' ')[0]!, pathTemplate: op.split(' ')[1]! })),
      ),
    hop: (method: string, path: string, status: number, headers: Record<string, string> = {}) =>
      adapter.recordHop(
        tappedHop({
          ...{ url: `${A}${path}`, persona: 'ada', exchangeId: `x${++seq}` },
          ...{ method, status, ...headers },
        }),
      ),
    rows: (workerId: string) =>
      run(workerId, 'open')
        .text.split('\n')
        .map(l => l.split('\t')),
  }
}

describe('one lease table', () => {
  it('16 workers racing for one operation and one directory: one winner each', async t => {
    const h = harness(t)
    h.declare(OP, 'GET /orders')
    for (const name of [OP, 'src/api/']) {
      const outs = await Promise.all(
        WORKERS.map(async w => {
          await Promise.resolve()
          return { w, out: h.run(w, 'claim', name) }
        }),
      )
      const winners = outs.filter(o => o.out.exitCode === 0)
      assert.equal(winners.length, 1, name)
      const [{ w: winner }] = winners as [(typeof winners)[number]]
      for (const { w, out } of outs)
        if (w !== winner) {
          assert.equal(out.exitCode, 2)
          assert.match(out.text, new RegExp(` is claimed by ${winner}$`))
        }
      assert.equal(h.run(winner, 'claim', name).exitCode, 0, "the holder's re-claim is a no-op")
    }
    assert.equal(h.counters.get('board.frontier_claimed_operation'), 1)
    assert.equal(h.counters.get('board.frontier_claimed_source_dir'), 1)
    assert.equal(h.counters.get('board.frontier_claim_contended'), 30)
  })

  const causes: readonly WorkerStopCause[] = [
    FINISHED,
    { kind: 'stopped_by_root' },
    { kind: 'run_stopped', status: 'aborted' },
    { kind: 'worker_error', status: 'unexpected' },
    { kind: 'worker_error', status: 'launch_failed' },
    { kind: 'infra_outage', status: 'provider_outage' },
  ]
  for (const cause of causes)
    it(`${JSON.stringify(cause)} gives every claim of the worker back at once, and only its own`, t => {
      const h = harness(t)
      h.declare(OP, 'GET /orders')
      const anchor = { ...UNANCHORED_LEAD, route: null }
      const { event } = h.board.postLead('w9', 'src', 'x', { kind: 'model_authored' }, anchor)
      for (const name of [OP, 'src/api/', String(event.seq)])
        assert.equal(h.run('w1', 'claim', name).exitCode, 0, name)
      assert.equal(h.run('w2', 'claim', 'src/db/').exitCode, 0)
      assert.throws(() => stoppedWorkerHoldsNoClaim(h.board.leads, 'w1'))
      h.board.recordWorkerLifecycle('w1', { phase: 'stopped', cause })
      stoppedWorkerHoldsNoClaim(h.board.leads, 'w1')
      assert.deepEqual(
        h.board.leads.frontierLeases().map(l => l.workerId),
        ['w2'],
      )
      for (const name of [OP, 'src/api/', String(event.seq)])
        assert.equal(h.run('w3', 'claim', name).exitCode, 0, `${name} is open again`)
      assert.equal(h.run('w3', 'claim', 'src/db/').exitCode, 2)
    })

  it('a claimed lead holds its operation, in the same table', t => {
    const h = harness(t)
    h.declare(OP)
    const posted = h.run('w1', 'lead', 'src', '--route', OP, 'no owner check')
    assert.equal(posted.exitCode, 0, posted.text)
    assert.equal(h.run('w1', 'claim', '1').exitCode, 0)
    assert.match(h.run('w2', 'claim', OP).text, / is claimed by w1$/)
    assert.ok(!h.rows('w2').some(([, name]) => name?.startsWith(OP)))
    assert.equal(h.run('w1', 'claim', OP).exitCode, 0)
  })

  it('claims only a row the list holds: no bare text, unknown route or unindexed directory', t => {
    const h = harness(t)
    h.declare(OP, `GET ${A.replace('app-a', 'app-b')}/orders`, 'GET /orders')
    for (const name of ['first', 'src/none/', '../etc', 'GET /nothing'])
      assert.match(h.run('w1', 'claim', name).text, /no row of kovo-board open/, name)
    assert.match(h.run('w1', 'claim', 'GET /orders').text, /names several rows, name one: /)
    assert.equal(h.run('w1', 'claim', `GET /orders @${A}`).exitCode, 0)
    assert.equal(h.run('w1', 'claim', '/repos/src/api').exitCode, 0)
    assert.equal(h.run('w1', 'claim', 'DELETE /orders/{id}').exitCode, 0)
  })
})

describe('kovo-board open', () => {
  it('prints OP and DIR rows with raw counts, and never says a directory is done', t => {
    const h = harness(t)
    h.declare(OP)
    h.hop('OPTIONS', '/orders', 204, { allow: 'GET, POST' })
    h.sources.followLead(1, { path: 'src/api/a.ts' as never, line: 1 })
    h.sources.noteShellCommand(['sed', '-n', '1,9p', '/repos/src/api/a.ts', '/repos/src/api/b.ts'])
    h.sources.noteShellCommand(['cat', '/repos/src/api/a.ts', '/repos/src/api/none.ts'])
    const text = h.run('w1', 'open').text
    assert.doesNotMatch(text, /audited|clean|done|reviewed/)
    assert.deepEqual(
      h.rows('w1').filter(([kind]) => kind === 'DIR'),
      [
        ['DIR', 'src/db/', 'open', 'readFiles=0/1', 'anchoredFiles=0'],
        ['DIR', 'src/api/', 'open', 'readFiles=2/3', 'anchoredFiles=1'],
      ],
    )
    const ops = h.rows('w1').filter(([kind]) => kind === 'OP')
    assert.ok(
      ops.some(([, name, state]) => name === `${OP} @${A}` && state === 'open'),
      text,
    )
    assert.ok(
      ops.some(
        ([, name, , , by]) => name === `POST /orders @${A}` && by === 'declared_by=Allow:x1',
      ),
    )
    // The coverage file carries the same facts.
    assert.deepEqual(h.adapter.coverage().source_dirs, [
      { dir: 'src/api/', readFiles: 2, indexedFiles: 3, anchoredFiles: 1 },
      { dir: 'src/db/', readFiles: 0, indexedFiles: 1, anchoredFiles: 0 },
    ])
    assert.deepEqual(
      h.adapter.coverage().open_operations.map(r => `${r.method} ${r.pathTemplate}`),
      [OP, 'OPTIONS /orders'],
    )
  })

  it('a directory read and anchored in full stays listed', t => {
    const h = harness(t)
    h.sources.noteShellCommand(['cat', '/repos/src/db/d.ts'])
    h.sources.followLead(1, { path: 'src/db/d.ts' as never, line: 1 })
    const row = h.rows('w1').find(([, name]) => name === 'src/db/')
    assert.deepEqual(row, ['DIR', 'src/db/', 'open', 'readFiles=1/1', 'anchoredFiles=1'])
  })

  it('a command names files by absolute path, or relative to the checkout or a cd into it', () => {
    const words = 'cd /repos/src && cat api/a.ts ; cd /tmp ; cat api/b.ts /repos/src/db/d.ts'
    const named = namedSourcePathsOf(words.split(' ')).filter(p => FILES.includes(p))
    assert.deepEqual(named, ['src/api/a.ts', 'src/db/d.ts'])
    // Raw words: `cat` is no indexed file, so it is never counted.
    const noCd = namedSourcePathsOf(['cat', 'src/api/a.ts', '/etc/passwd'])
    assert.deepEqual(noCd, ['cat', 'src/api/a.ts'])
  })

  it('the production Root lists real graph directories and counts what its shell named', async t => {
    const repo = writeCodeGraphCorpus()
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const { seen, coverage } = await runRootOverCorpus(
      repo,
      [
        bash('sed -n 1,20p /repos/app/base.py'),
        bash('kovo-board claim app/'),
        bash('kovo-board open'),
        ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
      ],
      undefined,
      { explicitOverride: 1 },
    )
    const listed = seen.at(-1)!.findLast(m => m.role === 'tool')?.content ?? ''
    assert.match(listed, /^DIR\tapp\/\theld_by_you\treadFiles=1\/2\tanchoredFiles=0$/m)
    assert.match(listed, /^DIR\tgo\/\topen\treadFiles=0\/1\tanchoredFiles=0$/m)
    assert.equal(coverage[0]!.source_dirs?.length, 5)
  })
})

describe("the Root's board delta", () => {
  const root = { kind: 'root', orchestrator: null as never, brief: '' } satisfies SwarmSessionRole

  it('keeps every Root-only channel and drops only lifecycle and area leads', () => {
    const { board } = factBoundBoard()
    const by = { kind: 'model_authored' } as const
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src' })
    board.claimAttempt('w1', 'src', { group: 'g', k: 2 })
    board.postNote('w1', 'a note')
    board.postFact('w1', 'a fact', UNANCHORED_LEAD)
    board.postSystemAlert('host', '[auth_degraded] ada')
    board.postMessage('w1', 'root', 'for the Root')
    board.postLead('w1', 'src', 'an area lead', by)
    board.postLead('w1', ROOT_ONLY_LEAD_AREA, 'a Root-only lead', by)
    board.markConfirmed({
      ...{ kind: 'floor', workerId: 'w1', oracle: 'cross_tenant_read', receiptId: 'r1' },
      ...{ operationKey: 'GET /items/:id', origin: null },
    })
    board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    const s = { board, role: root, workerId: 'root' }
    const labels = (view: ReturnType<typeof unseenBoardEvents>) =>
      view.events.map(e =>
        e.kind !== 'note' ? e.kind : e.audience === 'lead' ? `lead:${e.targetArea}` : e.audience,
      )
    const delta = unseenBoardEvents(s, 0, () => {})
    assert.equal(delta.cursor, board.head, 'a suppressed event is passed, never re-read')
    const kept = ['board', 'fact', 'all_workers', 'worker', 'lead:root-only', 'confirmed']
    assert.deepEqual(labels(delta), [...kept, 'attempt_group'])

    // The area lead is not lost: the next wait delivers it, though the Root's cursor is past it.
    const { opened } = board.leads.openSnapshot({ delivered: 0, read: board.head })
    assert.deepEqual(
      opened.map(l => l.text),
      ['an area lead'],
    )
    // A fresh context holds nothing yet, so its opening repeats nothing.
    assert.equal(openingBoardEvents(s, () => {}).events.length, board.head)
  })
})

describe('the coverage spill', () => {
  const factsOf = (n: number): RouteCoverageFacts => ({
    ...EMPTY_COVERAGE,
    operations: Array.from({ length: n }, (_, i) => surfaceRow(`GET /r${'x'.repeat(i)}`)),
  })
  function spillOver(hostDir: string) {
    const state = { n: 0, reads: 0 }
    const counters: string[] = []
    const spill = new RouteCoverageSpill(
      { hostDir, mountedAt: '/kovo-shared' },
      () => {
        state.reads += 1
        return factsOf(state.n)
      },
      name => void counters.push(name),
    )
    const onDisk = () => JSON.parse(readFileSync(join(hostDir, 'route-coverage.json'), 'utf8'))
    return { spill, state, counters, onDisk }
  }

  it('writes nothing inside the caller, folds a burst into few writes, and closes on the last state', async t => {
    const dir = tmp(t)
    const { spill, state, counters, onDisk } = spillOver(dir)
    for (state.n = 1; state.n <= 200; state.n += 1) spill.request()
    assert.deepEqual([state.reads, readdirSync(dir), spill.file], [0, [], null])
    await spill.flush()
    assert.equal(state.reads, 1)
    for (let i = 0; i < 20; i += 1) {
      state.n += 1
      spill.request()
      await new Promise(resolve => setImmediate(resolve))
    }
    state.n = 77
    await spill.close()
    assert.deepEqual(onDisk(), factsOf(77))
    assert.deepEqual(readdirSync(dir), ['route-coverage.json'], 'no temp file is left')
    assert.equal(spill.file, '/kovo-shared/route-coverage.json')
    state.n = 99
    spill.request()
    await new Promise(resolve => setImmediate(resolve))
    assert.deepEqual(onDisk(), factsOf(77), 'nothing is written after the close')
    assert.deepEqual(counters, ['root.route_coverage.request_after_close'])
  })

  it('a state recorded while a write runs is on disk after the flush', async t => {
    const { spill, state, onDisk } = spillOver(tmp(t))
    state.n = 1
    const first = spill.flush()
    await Promise.resolve()
    await Promise.resolve()
    assert.equal(state.reads, 1, 'the first write holds state 1')
    state.n = 2
    await Promise.all([first, spill.flush()])
    assert.deepEqual(onDisk(), factsOf(2))
  })

  it('a failed write is counted, rejects a flush, and the next write carries the facts', async t => {
    const dir = tmp(t)
    const { spill, counters, onDisk } = spillOver(dir)
    const target = join(dir, 'route-coverage.json')
    mkdirSync(join(target, 'in-the-way'), { recursive: true })
    await assert.rejects(spill.flush())
    assert.deepEqual(counters, ['root.route_coverage.write_failed'])
    rmSync(target, { recursive: true, force: true })
    await spill.flush()
    assert.deepEqual(onDisk(), factsOf(0))
  })

  it('the engine closes on the last facts of the run', async t => {
    const repo = writeCodeGraphCorpus()
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const { closed } = await runRootOverCorpus(
      repo,
      [
        bash('kovo-board route GET /admin --at app/views.py:14'),
        bash('kovo-board route POST /admin --at app/views.py:14'),
        ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
      ],
      undefined,
      { explicitOverride: 1 },
    )
    assert.deepEqual(
      closed.map(c => c.operations.map(o => o.op)),
      [['GET /admin', 'POST /admin']],
    )
  })
})
