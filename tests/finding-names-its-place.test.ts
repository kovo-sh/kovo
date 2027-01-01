/**
 * A finding names the function in the app's source that answered its request, and the one that stored its content. The
 * place comes from what the run holds already: the routes registered at a verified `path:line` and the code graph. It is
 * given only when one function is certain; otherwise the finding is stored without a place.
 * Real graph build, route registration, surface ledger, receipt persistence and store over a temp dir.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { buildFindingFixPrompt } from '../src/components/run/views/finding-proof-model.ts'
import type { CodeLocation } from '../src/domain.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { stageCodeGraph } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { createFindingPlaceReader } from '../src/server/engine/coding-swarm/finding-place.ts'
import {
  bindHostReceiptPersistence,
  type HostReceiptTarget,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const APP = 'http://127.0.0.1:4310'
const REPO = 'acme/notes'
const ANSWERS = 'the function that answers this page'
const STORES = 'the function that stores its content'

/** A route table that hands named functions over, and the module they live in. */
const TABLE_APP = {
  'notes/urls.py': [
    'from .views import notes, add_note, export_notes',
    'urlpatterns = [',
    "    path('notes/', login_required(notes), name='notes'),",
    '    path(',
    "        'notes/add/',",
    '        login_required(add_note),',
    '    ),',
    "    path('notes/export/', export_notes),",
    ']',
  ],
  'notes/views.py': [
    'def clean(text):',
    '    return text.strip()',
    '',
    'def notes(request):',
    '    rows = load()',
    '    return render(request, rows)',
    '',
    'def add_note(request):',
    "    text = clean(request.POST['text'])",
    '    save(text)',
    '',
    'def export_notes(request):',
    '    return dump()',
  ],
}

/** Handlers written in place, inside a function that only sets the routes up. */
const INLINE_APP = {
  'src/orders.mjs': [
    'const toRow = o => ({ id: o.id })',
    'export function mount(router) {',
    '  const orders = new Map()',
    "  router.get('/api/orders', (req, res) => {",
    '    res.json([...orders.values()].map(o => toRow(o)))',
    '  })',
    "  router.post('/api/orders', requireUser, save)",
    "  router.post('/api/refunds', (req, res) => {",
    '    res.json({ ok: true })',
    '  })',
    '}',
    'function requireUser(req, res, next) { next() }',
    'function save(req, res) { res.json({}) }',
  ],
}

type Files = Readonly<Record<string, readonly string[]>>

/** A scan of an app whose source it has. `source` registers routes the way a worker does. */
async function scan(t: TestContext, files: Files) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-finding-place-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repoRoot = join(root, 'repos', REPO)
  const planeDir = join(root, 'shared')
  const write = (path: string, lines: readonly string[]): void => {
    mkdirSync(dirname(join(repoRoot, path)), { recursive: true })
    writeFileSync(join(repoRoot, path), `${lines.join('\n')}\n`)
  }
  for (const [path, lines] of Object.entries(files)) write(path, lines)
  mkdirSync(planeDir)
  const counts = new Map<string, number>()
  const bump = (name: string): void => void counts.set(name, (counts.get(name) ?? 0) + 1)
  await stageCodeGraph(repoRoot, planeDir, bump, new AbortController().signal, UNRECORDED_TURN0)
  assert.equal(counts.get('surface.code_graph.built'), 1)

  const ledger = new RunSurfaceLedger()
  const sink = new SourceRouteSink()
  sink.bind({
    repoRoot,
    plane: { hostDir: planeDir, mountedAt: planeDir },
    routeLedger: new RunSurfaceAdapter({
      target: APP,
      ledger,
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    }),
    spillRouteCoverage: () => {},
  })
  const store = openPrimedStore(join(root, 'store'))
  t.after(() => store.close())
  const { run } = await setupApprovedRun(store, { seeds: [APP] })
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'place', 'test')
  const factLog = createHostFactLog()
  const recording = createRecordingFindingSink({ storage: store, run, assignment, secrets: [] })
  const persist = bindHostReceiptPersistence({ sink: recording.sink, factLog, secrets: [] })
  const placeOf = createFindingPlaceReader({
    ...{ ledger, repoRoot, mountedRepos: [REPO], planeDir: () => planeDir, bump },
  })
  let n = 0
  const send = (op: string, graphql?: string): string => {
    const [method = '', pathAndQuery = ''] = op.split(' ')
    const exchangeId = `ex-${++n}`
    factLog.recordExchange({
      ...{ exchangeId, origin: APP, method, pathAndQuery, status: 200, actor: 'writer' },
      ...(graphql === undefined
        ? {}
        : {
            requestHeaders: { 'content-type': 'application/json' },
            rawRequestBody: JSON.stringify({ query: graphql }),
          }),
    })
    return exchangeId
  }
  const confirm = (
    oracle: string,
    exchangeId: string,
    target: HostReceiptTarget = { kind: 'probe_exchange', exchangeId },
  ) => {
    const ref = persist(
      {
        ...{ oracle, vulnClass: oracle === 'cross_tenant_read' ? 'bola' : oracle },
        ...{ confirmed: true, reasonCode: 'kernel_confirmed', exchangeIds: [exchangeId] },
        ...{ oobEventIds: [], target, settlement: 'two_round' },
      },
      placeOf,
    )
    assert.ok(ref, 'the finding is stored, with a place or without one')
    return store.queryFindings(run.id).find(f => f.id === ref.findingId)!
  }
  return {
    ...{ store, run, ledger, counts, write, send, confirm },
    source: (...rows: string[]) => {
      const out = sink.registerRoutes('w1', rows.join('\n'))
      assert.equal(out.kind, 'registered', JSON.stringify(out))
    },
    /** The places of a finding shown by one request. */
    placesOf: (op: string, graphql?: string): readonly CodeLocation[] =>
      confirm('cross_tenant_read', send(op, graphql)).codeLocations ?? [],
  }
}

const place = (file: string, startLine: number, endLine: number, label = ANSWERS) => ({
  ...{ repo: REPO, file, startLine, endLine, label },
})

test('one handler: the finding names its file and line, also when the route was read inside it or on its table', async t => {
  const s = await scan(t, TABLE_APP)
  s.source('GET /notes notes/urls.py:3', 'GET /notes notes/views.py:5')
  assert.deepEqual(s.placesOf('GET /notes/?page=2'), [place('notes/views.py', 4, 6)])
  assert.equal(s.counts.get('finding.place_named'), 1)
  s.source('GET /notes/export notes/urls.py:8')
  assert.deepEqual(s.placesOf('GET /notes/export/'), [place('notes/views.py', 12, 13)])
})

test('a handler written in place is named by the line it starts on, never the function that sets routes up', async t => {
  const s = await scan(t, INLINE_APP)
  s.source('GET /api/orders src/orders.mjs:5', 'POST /api/refunds src/orders.mjs:2')
  assert.deepEqual(s.placesOf('GET /api/orders'), [place('src/orders.mjs', 4, 6)])
  assert.deepEqual(
    s.placesOf('POST /api/refunds'),
    [],
    'only `mount` was named, which answers nothing',
  )
})

test('decorators and class prefixes name the handler, and a handler of another method is not it', async t => {
  const s = await scan(t, {
    'api/items.py': [
      "@app.get('/items')",
      'def list_items():',
      '    return []',
      '',
      "@app.post('/items')",
      'def add_item():',
      '    return 1',
    ],
    'src/ItemController.java': [
      '@RequestMapping("/stock")',
      'public class ItemController {',
      '  @PatchMapping("/{id}")',
      '  public Item patch(long id) {',
      '    return null;',
      '  }',
      '}',
    ],
  })
  s.source('GET,POST /items api/items.py:3', 'PATCH /stock/{id} src/ItemController.java:3')
  assert.deepEqual(s.placesOf('GET /items'), [place('api/items.py', 2, 3)])
  assert.deepEqual(s.placesOf('POST /items'), [], 'line 3 lies in the function that answers GET')
  assert.deepEqual(s.placesOf('PATCH /stock/41'), [place('src/ItemController.java', 4, 6)])
})

test('a function named after the method in the directory of the route is its handler', async t => {
  const s = await scan(t, {
    'app/api/orders/route.ts': [
      'export async function GET() {',
      '  return Response.json([])',
      '}',
      'export async function POST() {',
      '  return Response.json({})',
      '}',
    ],
  })
  s.source('POST /api/orders app/api/orders/route.ts:5')
  assert.deepEqual(s.placesOf('POST /api/orders'), [place('app/api/orders/route.ts', 4, 6)])
})

test('two that could be it: no place', async t => {
  const s = await scan(t, INLINE_APP)
  s.source('POST /api/orders src/orders.mjs:7', 'POST /api/orders src/orders.mjs:13')
  assert.deepEqual(s.placesOf('POST /api/orders'), [], 'the call hands over two functions')

  const twice = await scan(t, {
    ...TABLE_APP,
    'notes/old_urls.py': ['from .views import clean', "urlpatterns = [path('notes/', clean)]"],
  })
  twice.source('GET /notes notes/views.py:4', 'GET /notes notes/views.py:1')
  assert.deepEqual(twice.placesOf('GET /notes'), [], 'two tables give the route two functions')
})

test('a helper the route was read at, or a line of a spec document, is no handler', async t => {
  const s = await scan(t, TABLE_APP)
  s.source('POST /notes/add notes/views.py:2')
  assert.deepEqual(s.placesOf('POST /notes/add/'), [])
  s.store.upsertEndpoint({
    ...{ runId: s.run.id, origin: APP, method: 'GET', pathTemplate: '/declared' },
    ...{ source: 'repo_ast', scopeRevision: s.run.scopeRevision },
    codeLocation: { repo: REPO, file: 'openapi.yaml', startLine: 7, endLine: 10 },
  })
  assert.deepEqual(s.placesOf('GET /declared'), [])
})

test('a route with a language in front is the one the source spells without it, once the app shows so', async t => {
  const s = await scan(t, TABLE_APP)
  s.source('GET /notes notes/views.py:4')
  assert.deepEqual(s.placesOf('GET /en/notes'), [], 'nothing ties the two yet')
  const answer = (path: string, status: number, locationTemplate: string | null): void => {
    s.ledger.recordExchange({
      ...{
        origin: APP,
        method: 'GET',
        path,
        status,
        locationTemplate,
        credentialBearing: { kind: 'none' } as const,
        persona: 'writer',
      },
      ...{ authenticated: true, wireObservedServedIdParams: [], attestedOwners: [] },
      ...{ exchangeId: `a-${path}`, workerId: 'w1', roundId: 'r1', liveExemplar: null },
      universe: { kind: 'canonical' },
    })
  }
  answer('/notes', 302, '/en/notes')
  answer('/en/notes', 200, null)
  assert.deepEqual(s.placesOf('GET /en/notes?page=1'), [place('notes/views.py', 4, 6)])
})

test('a file that has changed since the scan read it gives no place', async t => {
  const s = await scan(t, TABLE_APP)
  s.source('GET /notes notes/views.py:4', 'GET /notes/export notes/views.py:12')
  s.write('notes/views.py', ['import os', ...TABLE_APP['notes/views.py']])
  assert.deepEqual(s.placesOf('GET /notes'), [])
  s.write('notes/views.py', TABLE_APP['notes/views.py'])
  assert.deepEqual(s.placesOf('GET /notes'), [place('notes/views.py', 4, 6)])
  s.write('notes/urls.py', ['urlpatterns = []'])
  assert.deepEqual(s.placesOf('GET /notes/export'), [], 'the table is read again too')
})

test('operations that share one URL name no function: the one there only hands them on', async t => {
  const s = await scan(t, {
    'src/graph.mjs': ["router.post('/graphql', (req, res) => {", '  res.json(run(req.body))', '})'],
  })
  s.source('POST /graphql src/graph.mjs:1')
  assert.deepEqual(s.placesOf('POST /graphql', 'mutation { renameProject(id: 1) { id } }'), [])
})

test('a graph that does not read never costs the finding', async t => {
  const s = await scan(t, TABLE_APP)
  s.source('GET /notes notes/views.py:4')
  const broken = createFindingPlaceReader({
    ...{ ledger: s.ledger, repoRoot: '/nowhere', mountedRepos: [REPO] },
    ...{
      planeDir: () => {
        throw new Error('gone')
      },
      bump: name => void s.counts.set(name, 1),
    },
  })
  assert.equal(broken({ origin: APP, method: 'GET', path: '/notes' }), null)
  assert.equal(s.counts.get('finding.place_unreadable'), 1)
})

test('stored content: the function that shows it and the one that stores it, in the row and the fix prompt', async t => {
  const s = await scan(t, TABLE_APP)
  s.source('GET /notes notes/views.py:4', 'POST /notes/add notes/views.py:9')
  const finding = s.confirm('xss_stored', s.send('POST /notes/add/'), {
    kind: 'executing_page',
    page: { navigationId: 'r2:1:nav:1', origin: APP, path: '/notes/' },
  })
  assert.deepEqual(finding.codeLocations, [
    place('notes/views.py', 4, 6),
    place('notes/views.py', 8, 10, STORES),
  ])
  const dashboard = buildFindingFixPrompt(finding)
  assert.ok(dashboard.includes(`\`${REPO}/notes/views.py:4-6\` — ${ANSWERS}`), dashboard)
  assert.ok(dashboard.includes(`\`${REPO}/notes/views.py:8-10\` — ${STORES}`), dashboard)
})

test('one function that shows and stores is one place', async t => {
  const s = await scan(t, {
    'urls.py': ['from views import board', "urlpatterns = [path('board/', board)]"],
    'views.py': ['def board(request):', '    return render(request)'],
  })
  s.source('GET,POST /board views.py:1')
  const finding = s.confirm('xss_stored', s.send('POST /board/'), {
    kind: 'executing_page',
    page: { navigationId: 'r2:1:nav:1', origin: APP, path: '/board/' },
  })
  assert.deepEqual(finding.codeLocations, [
    place('views.py', 1, 2, `${ANSWERS} and stores its content`),
  ])
})
