/**
 * What an anchor retires, and what the Root's per-turn footer says is left (`$0`, unmocked, < 5s): a real code graph, the
 * real source-route sink, surface ledger and orchestrator. One anchored route never retires the other handlers of its
 * file, a directory read in part stays counted, and every count is on a regular turn, holding no `finish_scan`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  readCodeGraphIndex,
  stageCodeGraph,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { FINISH_SCAN_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const TARGET = 'http://app-a.test'
const NOTES = 'src/notes/handlers.ts'
const FILES = {
  // Lines 1-3 `list`, 4-6 `save`; `shape` (7-9) is called by both, so it is no handler.
  [NOTES]: [
    'export function list(req, res) {',
    '  res.json(shape(req))',
    '}',
    'export function save(req, res) {',
    '  res.json(shape(req))',
    '}',
    'function shape(req) {',
    '  return req.body',
    '}',
  ],
  'src/notes/store.ts': ['export const rows = []'],
  'src/routes.ts': [
    "import { list, save } from './notes/handlers'",
    "router.get('/notes', list)",
    "router.post('/notes', save)",
  ],
}

async function run(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p87-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repoRoot, hostDir] = [join(dir, 'repo'), join(dir, 'shared')]
  mkdirSync(hostDir)
  for (const [path, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(repoRoot, path)), { recursive: true })
    writeFileSync(join(repoRoot, path), `${lines.join('\n')}\n`)
  }
  await stageCodeGraph(repoRoot, hostDir, () => {}, new AbortController().signal, UNRECORDED_TURN0)
  const adapter = new RunSurfaceAdapter({
    ...{ target: TARGET, ledger: new RunSurfaceLedger(), counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true }],
  })
  adapter.bindCodeGraph(() => readCodeGraphIndex(hostDir, name => assert.fail(name)))
  const sources = new SourceRouteSink()
  const plane = { hostDir, mountedAt: '/kovo-shared' }
  sources.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  const none = { authz: 0, nonAuthz: 0 }
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('the host starts no worker'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    ...{ activeChildren: () => 0, uncollectedReports: () => 0 },
    ...{ provesRun: () => none, confirmed: () => none },
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    ...{ authenticatedPersonaSends: () => [], personaExchanges: () => [] },
    ...emptySurfaceHost(),
    surfaceTally: () => adapter.tally(),
    ...{
      spendUsd: () => 1,
      mainPartMoney: () => moneyLeft(10, 1),
      elapsedSec: () => 60,
      counter: () => {},
    },
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    ...{ board: new SwarmBoard(() => {}), host, rootId: 'root', leadPacket: () => null },
    now: () => 0,
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
  })
  return {
    ...{ adapter, sources, root },
    register: (row: string) =>
      assert.equal(sources.registerRoutes('w1', row).kind, 'registered', row),
    unread: () => adapter.tally().unreadHandlers.map(h => `${h.path}:${h.line} ${h.name}`),
    /** The `open_work(...)` text of the footer a regular turn appends once an earlier one was shown. */
    openWork: () => {
      const shown = renderRootFooterDelta(root.footerSegments(), FRESH_ROOT_FOOTER)
      const next = renderRootFooterDelta(root.footerSegments(), shown.state).text
      return /open_work\([^)]*\)/.exec(next)?.[0] ?? ''
    },
  }
}

describe('handlers of an anchored file', () => {
  it('one anchored route leaves the other handler unread, until an anchor names it', async t => {
    const s = await run(t)
    assert.deepEqual(s.unread(), [], 'a file no anchor names is unread as a whole')
    s.sources.noteShellCommand(['cat', NOTES])
    s.register(`GET /notes ${NOTES}:1`)
    assert.deepEqual(s.unread(), [`${NOTES}:4 save`], 'reading the file retires no handler')
    assert.match(s.openWork(), / unread_handlers=1\b/)
    assert.deepEqual(s.adapter.coverage().unread_handlers, [{ path: NOTES, line: 4, name: 'save' }])
    s.register(`POST /notes ${NOTES}:5`)
    assert.deepEqual(s.unread(), [])
    assert.doesNotMatch(s.openWork(), /unread_handlers/)
  })

  it('a line that hands the handler over names it, and so does a lead', async t => {
    const s = await run(t)
    s.sources.followLead(1, { path: NOTES as never, line: 2 })
    assert.deepEqual(s.unread(), [`${NOTES}:4 save`])
    s.register('GET /notes src/routes.ts:2')
    assert.deepEqual(s.unread(), [`${NOTES}:4 save`], 'that line hands over another one')
    s.register('POST /notes src/routes.ts:3')
    assert.deepEqual(s.unread(), [])
  })
})

describe('a directory read in part', () => {
  it('stays counted until its last file is named', async t => {
    const s = await run(t)
    assert.match(s.openWork(), /unread_dirs=2\)$/)
    s.sources.noteShellCommand(['cat', NOTES])
    assert.deepEqual(s.adapter.tally().partlyReadDirs, ['src/notes/'])
    assert.match(s.openWork(), /unread_dirs=1 partly_read_dirs=1\)$/)
    s.sources.noteShellCommand(['cat', 'src/notes/store.ts', 'src/routes.ts'])
    assert.equal(s.openWork(), '')
  })

  it('stays counted while a handler in it is unread', async t => {
    const s = await run(t)
    s.sources.noteShellCommand(['cat', ...Object.keys(FILES)])
    s.register(`GET /notes ${NOTES}:1`)
    assert.deepEqual(s.adapter.tally().partlyReadDirs, ['src/notes/'])
    s.register(`POST /notes ${NOTES}:4`)
    assert.deepEqual(s.adapter.tally().partlyReadDirs, [])
  })
})

it('a regular turn counts the unproved served writes and unread handlers, and neither holds finish_scan', async t => {
  const s = await run(t)
  s.register(`GET /notes ${NOTES}:1`)
  const url = `${TARGET}/notes`
  const hop = tappedHop({ url, method: 'POST', persona: 'mia', status: 201, exchangeId: 'x1' })
  s.adapter.recordHop({ ...hop, lane: { kind: 'settled', workerId: 'w1', roundId: 'r1' } })
  assert.match(s.openWork(), / unsettled_2xx_writes=1 .* unread_handlers=1\)$/)
  const finish = { disposition: 'verified', summary: 'done' }
  const args = JSON.stringify(finish)
  const call = { name: FINISH_SCAN_PI_TOOL.name, arguments: args }
  const outcome = await s.root.dispatch({ id: 'c1', type: 'function', function: call })
  assert.deepEqual(outcome, { kind: 'finished', ...finish })
})
