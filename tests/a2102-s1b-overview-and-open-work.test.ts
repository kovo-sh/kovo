/**
 * A Root with no sub-worker reads what nothing reached yet on its own turns, not from a worker's exit (Rung 1, `$0`, no
 * internal mocks: real code graph, checkout walk, ledger, adapter, orchestrator and coverage spill):
 *   - the code-graph overview names every directory, the small tenth one too;
 *   - unsent writes and unvisited source directories are named; unsent reads and unplaced GraphQL fields are counted, and
 *     the field the line points at holds exactly those rows;
 *   - clean twin: what a request reached, a refusal included, is no longer listed, and no list holds a `finish_scan`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { parseRepoRelativePath } from '../src/server/core/path/repo-relative-path.ts'
import { buildCodeGraph } from '../src/server/discovery/code-graph/index.ts'
import { renderOverview } from '../src/server/discovery/code-graph/overview.ts'
import { readLiveSourceDirs } from '../src/server/engine/coding-swarm/live-source-dirs.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  FRESH_ROLE_PROGRESS,
  roleProgressFacts,
} from '../src/server/engine/coding-swarm/root-session.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost, NO_PROVES_LINE } from './helpers/root-surface-host.ts'
import { tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const SERVICES = Array.from({ length: 9 }, (_, i) => `service${i}`)

/** Nine busy top-level directories, and a tenth that holds one small file. */
function checkout(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'a2102-s1b-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const busy = 'export function a() {}\nexport function b() {}\n'
  const files = [
    ...SERVICES.map(s => [`${s}/api.ts`, busy]),
    ['proxy/x.ts', 'export const x = 1\n'],
  ]
  for (const [path, text] of files) {
    mkdirSync(dirname(join(root, path!)), { recursive: true })
    writeFileSync(join(root, path!), text!)
  }
  return root
}

function soloRoot(t: TestContext) {
  const repo = checkout(t)
  const shared = mkdtempSync(join(tmpdir(), 'a2102-s1b-plane-'))
  t.after(() => rmSync(shared, { recursive: true, force: true }))
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger: new RunSurfaceLedger(), counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true }],
  })
  const anchored: string[] = []
  const live = readLiveSourceDirs(repo, () => {})
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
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
    anchoredDirs: () => anchored,
    liveSourceDirs: () => live,
    surfaceTally: () => adapter.tally(),
    routeCoverage: () => ({ ...adapter.coverage(), anchoredDirs: anchored, unvisitedDirs: [] }),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(10, 1),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 1 } },
    board: new SwarmBoard(),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => 0,
  })
  root.bindSharedPlane({ hostDir: shared, mountedAt: '/kovo-shared' })
  let shown = FRESH_ROLE_PROGRESS
  let n = 0
  return {
    adapter,
    anchored,
    root,
    /** The `[host facts]` lines of the Root's next turn. */
    turn: (): string[] => {
      const role = { kind: 'root', brief: '', orchestrator: root } as const
      const { text, state } = roleProgressFacts(role, () => {}, shown, null)
      shown = state
      return text.split('\n').filter(l => l.startsWith('[host facts] '))
    },
    send(op: string, status: number): void {
      const [method = '', path = ''] = op.split(' ')
      const sent = { url: `${APP}${path}`, method, persona: 'mia', status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop(sent))
    },
    coverage: async () => {
      await root.flushRouteCoverage()
      return JSON.parse(readFileSync(join(shared, 'route-coverage.json'), 'utf8'))
    },
  }
}

const finish = (root: RootOrchestrator) =>
  root.dispatch({
    id: 'f',
    type: 'function',
    function: {
      name: 'finish_scan',
      arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
    },
  })

test('the overview names every directory, the tenth and smallest too', async t => {
  const dbPath = join(checkout(t), 'graph.sqlite')
  await buildCodeGraph(checkout(t), dbPath, null, UNRECORDED_TURN0)
  const db = new DatabaseSync(dbPath, { readOnly: true })
  t.after(() => db.close())
  const line = renderOverview(db)
    .split('\n')
    .find(l => l.startsWith('dirs '))
  assert.deepEqual(
    line?.match(/\w+ \(\d+f/g),
    [...SERVICES, 'proxy'].map(d => `${d} (1f`),
  )
})

describe('what nothing reached yet, on a solo Root turn', () => {
  const seed = (s: ReturnType<typeof soloRoot>) => {
    s.adapter.seedDeclaredRoutes([
      { method: 'POST', pathTemplate: '/servers/new' },
      { method: 'GET', pathTemplate: '/messages/hook' },
      { method: 'GET', pathTemplate: '/reports' },
    ])
    const declaring = parseRepoRelativePath('schema.graphql')
    assert.ok(declaring.kind === 'ok')
    const declaringFile = declaring.path
    s.adapter.seedDeclaredGraphql([
      {
        opType: 'query',
        field: 'me',
        args: [],
        line: 4,
        declaringFile,
        schemaGroup: 'sdl' as never,
      },
    ])
  }

  test('TP: the first turn names the writes, reads and directories, and points at the rows it counts', async t => {
    const s = soloRoot(t)
    seed(s)
    assert.deepEqual(s.turn(), [
      NO_PROVES_LINE,
      '[host facts] unsent_mutating_ops=1 [POST /servers/new]',
      `[host facts] unvisited_source_dirs=10 [${['proxy/', ...SERVICES.map(d => `${d}/`)].join('; ')}]`,
      '[host facts] unsent_source_reads=2 [GET /messages/hook; GET /reports]',
      '[host facts] unplaced_graphql_ops=1 (rows: .unplaced_graphql_operations in route-coverage.json)',
    ])
    assert.deepEqual(s.turn(), [NO_PROVES_LINE], 'no list changed')
    const { unsent_source_reads: reads, unplaced_graphql_operations: fields } = await s.coverage()
    assert.deepEqual(
      reads.map((r: { op: string }) => r.op),
      ['GET /messages/hook', 'GET /reports'],
    )
    assert.deepEqual(
      fields.map((f: { field: string }) => f.field),
      ['me'],
    )
  })

  test('clean twin: refused requests and an anchor close their unsent rows; none of the rest holds finish_scan', async t => {
    const s = soloRoot(t)
    seed(s)
    s.turn()
    s.send('POST /servers/new', 403)
    s.send('GET /messages/hook', 403)
    s.anchored.push('proxy/')
    assert.deepEqual(s.turn(), [
      NO_PROVES_LINE,
      '[host facts] unsent_mutating_ops=none',
      '[host facts] probed_unserved_ops=2 [POST /servers/new answered=mia:403 untested=anonymous; ' +
        'GET /messages/hook answered=mia:403 untested=anonymous]',
      '[host facts] unvisited_source_dirs=9 -[proxy/]',
      '[host facts] unsent_source_reads=1 -[GET /messages/hook]',
    ])
    assert.equal((await finish(s.root)).kind, 'finished')
  })

  test('a swap that leaves the count alone is still stated', t => {
    const s = soloRoot(t)
    seed(s)
    s.turn()
    s.send('GET /reports', 403)
    s.adapter.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/exports' }])
    assert.deepEqual(s.turn(), [
      NO_PROVES_LINE,
      '[host facts] probed_unserved_ops=1 [GET /reports answered=mia:403 untested=anonymous]',
      '[host facts] unsent_source_reads=2 +[GET /exports] -[GET /reports]',
    ])
  })

  test('an unsent write says which personas its path already served', t => {
    const s = soloRoot(t)
    s.send('GET /notes', 200)
    s.adapter.seedDeclaredRoutes([{ method: 'POST', pathTemplate: '/notes' }])
    assert.deepEqual(s.turn().slice(0, 3), [
      NO_PROVES_LINE,
      '[host facts] unproved_served_claims=1 [GET /notes (authz,input_execution,header_contract,disclosure) ' +
        'coverage=single_persona_2xx served=mia untested=anonymous proves=0]',
      '[host facts] unsent_mutating_ops=1 [POST /notes (sibling_acted=mia)]',
    ])
  })
})
