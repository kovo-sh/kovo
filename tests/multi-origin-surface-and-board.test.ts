/**
 * A route on a second in-scope origin stays on that origin (Rung 1, no internal mock): the repo spec's rows, `kovo-board
 * route`, `declareSource` and `kovo-board lead --route` all keep it, a request there joins the same operation, and an
 * origin out of scope is refused with nothing written.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { uncoveredNote } from '../src/server/core/scope/uncovered-origins.ts'
import { parseSourceOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { readScopedOperation } from '../src/server/engine/coding-swarm/scoped-operation-spelling.ts'
import { repoSpecRows } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  SHARED_FACTS_FILE,
  SOURCE_ROUTES_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { appendSharedFact } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const TARGET = 'http://app-a.test'
const OTHER = 'http://svc-b.test'
const EVIL = 'http://evil.invalid'
const HANDLER = 'src/items.ts'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-multi-origin-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function harness(t: TestContext) {
  const dir = tempDir(t)
  mkdirSync(join(dir, 'repo/src'), { recursive: true })
  writeFileSync(
    join(dir, 'repo', HANDLER),
    `app.get('/items/:id', (req, res) => send(req.query.q))\n`,
  )
  const ledger = new RunSurfaceLedger()
  const counters = new Map<string, number>()
  const adapter = new RunSurfaceAdapter({
    ...{ ledger, target: TARGET, personas: [], onAnomaly: () => {} },
    counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  adapter.bindAllowedOrigins([TARGET, OTHER])
  const sink = new SourceRouteSink()
  sink.bind({
    repoRoot: join(dir, 'repo'),
    plane: { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  const { board } = factBoundBoard()
  const file = join(dir, 'shared', SOURCE_ROUTES_FILE)
  return {
    ...{ adapter, board, counters },
    run: (...argv: string[]) =>
      runKovoBoardCommand(board, 'w1', argv, undefined, sink, boardLeadHost()),
    operations: () =>
      ledger.snapshot().operations.map(o => ({
        at: `${o.identity.origin} ${o.identity.operation.key}`,
        sources: o.sources,
        statuses: o.answers.map(a => a.status),
      })),
    written: () => (existsSync(file) ? readFileSync(file, 'utf8') : ''),
  }
}

describe('repoSpecRows', () => {
  const rowsOf = (t: TestContext, servers: object, origins: readonly [string, ...string[]]) => {
    const root = tempDir(t)
    const doc = {
      openapi: '3.0.0',
      ...servers,
      paths: { '/items/{id}': { get: { responses: {} } } },
    }
    writeFileSync(join(root, 'openapi.json'), JSON.stringify(doc))
    const { records } = buildSurfaceTopology(root, null).openapiRoutes
    return repoSpecRows(records, origins).map(r => r.opKey)
  }

  it('keeps a spec that names no origin on the target and on each other in-scope origin', t => {
    assert.deepEqual(rowsOf(t, {}, [TARGET, OTHER]), [
      'http:GET /items/:id',
      `http:GET ${OTHER}/items/:id`,
    ])
    assert.deepEqual(rowsOf(t, {}, [TARGET]), ['http:GET /items/:id'])
  })

  it('keeps a relative server beside a named host on the target alone', t => {
    const servers = { servers: [{ url: '/v1' }, { url: `${OTHER}/api` }] }
    assert.deepEqual(rowsOf(t, servers, [TARGET, OTHER]), [
      'http:GET /v1/items/:id',
      `http:GET ${OTHER}/api/items/:id`,
    ])
    assert.deepEqual(rowsOf(t, { servers: [{ url: '/v1' }] }, [TARGET, OTHER]), [
      'http:GET /v1/items/:id',
      `http:GET ${OTHER}/v1/items/:id`,
    ])
  })

  it('leaves a spec that names one in-scope server on that server alone', t => {
    const servers = { servers: [{ url: `${OTHER}/v1` }] }
    assert.deepEqual(rowsOf(t, servers, [TARGET, OTHER]), [`http:GET ${OTHER}/v1/items/:id`])
  })
})

describe('kovo-board route on a second origin', () => {
  for (const [form, argv] of [
    ['an absolute URL', ['GET', `${OTHER}/items/:id`, '--at', `${HANDLER}:1`]],
    ['--origin', ['GET', '/items/:id', '--at', `${HANDLER}:1`, '--origin', OTHER]],
    [
      'both, spelled apart',
      ['GET', 'HTTP://SVC-B.test:80/items/:id', `${HANDLER}:1`, '--origin', `${OTHER}/`],
    ],
  ] as const)
    it(`${form} registers there, and a request there joins the row`, t => {
      const h = harness(t)
      const out = h.run('route', ...argv)
      assert.equal(out.exitCode, 0, out.text)
      assert.equal(JSON.parse(h.written()).pathTemplate, `${OTHER}/items/:id`)
      assert.equal(h.counters.get('route_ledger.source_routes_spelled'), 1)
      h.adapter.recordHop(
        tappedHop({
          ...{ url: `${OTHER}/items/7`, persona: 'alice', status: 200 },
          ...{ exchangeId: 'e1', isProveRound: true },
        }),
      )
      const [row, ...rest] = h.operations()
      assert.deepEqual(rest, [])
      assert.equal(row!.at, `${OTHER} GET /items/:id`)
      assert.ok(row!.sources.includes('source_attested'))
      assert.deepEqual(row!.statuses, [200])
    })

  it('a bare row and one naming the target are the same route', t => {
    const h = harness(t)
    h.run('route', 'GET', '/items/:id', `${HANDLER}:1`)
    const again = h.run('route', 'GET', `${TARGET}/items/:id`, `${HANDLER}:1`)
    assert.match(again.text, /registered 0 .*1 already registered/)
    assert.deepEqual(
      h.operations().map(o => o.at),
      [`${TARGET} GET /items/:id`],
    )
  })

  it('refuses an origin out of scope and writes nothing', t => {
    const h = harness(t)
    for (const argv of [
      ['GET', `${EVIL}/items/:id`, `${HANDLER}:1`],
      ['GET', '/items/:id', `${HANDLER}:1`, '--origin', EVIL],
    ]) {
      const out = h.run('route', ...argv)
      assert.equal(out.exitCode, 2)
      assert.match(out.text, /evil\.invalid is out of scope; in-scope origins: .*app-a.*svc-b/)
    }
    const late = h.run('route', 'GET', '/items/:id', `${HANDLER}:1`, 'guard', '--origin', OTHER)
    assert.match(late.text, /'--origin' in the guard note/)
    assert.equal(h.written(), '')
    assert.deepEqual(h.operations(), [])
  })
})

it('declareSource takes an in-scope origin and counts the row it refuses', t => {
  const h = harness(t)
  const kept = { method: 'GET', pathTemplate: `${OTHER}/items/{id}` }
  const taken = h.adapter.declareSource([
    kept,
    { method: 'GET', pathTemplate: `${EVIL}/items/{id}` },
  ])
  assert.deepEqual([...taken], [kept])
  assert.deepEqual(
    h.operations().map(o => o.at),
    [`${OTHER} GET /items/:id`],
  )
  assert.equal(h.counters.get('route_ledger.source_route_out_of_scope_origin'), 1)
})

describe('kovo-board lead --route on a second origin', () => {
  const leadsOf = (h: ReturnType<typeof harness>) =>
    h.board.leads.rows().map(({ lead }) => [lead.origin, lead.route, lead.routePath])

  for (const [form, flags] of [
    ['an absolute URL', ['--route', `GET ${OTHER}/items/{id}`]],
    ['--origin first', ['--origin', OTHER, '--route', 'GET /items/{id}']],
  ] as const)
    it(`${form} keeps the origin on the lead, its line and its registered route`, t => {
      const h = harness(t)
      const out = h.run('lead', 'items', ...flags, '--at', `${HANDLER}:1`, 'no', 'owner', 'check')
      assert.equal(out.exitCode, 0, out.text)
      assert.doesNotMatch(out.text, /not registered/)
      assert.deepEqual(leadsOf(h), [[OTHER, 'GET /items/:id', '/items/{id}']])
      assert.match(h.run('leads').text, /\[GET http:\/\/svc-b\.test\/items\/:id\]/)
      assert.deepEqual(
        h.operations().map(o => o.at),
        [`${OTHER} GET /items/:id`],
      )
    })

  it('a bare route still names no origin', t => {
    const h = harness(t)
    h.run('lead', 'items', '--route', 'GET /items/{id}', 'no owner check')
    assert.deepEqual(leadsOf(h), [[null, 'GET /items/:id', '/items/{id}']])
  })

  it('a fact scoped there names the origin on the board and in its durable mirror', t => {
    const h = harness(t)
    const out = h.run(
      ...['fact', '--route', `GET ${OTHER}/items/{id}`],
      ...['--basis', 'source_only', 'owner checked'],
    )
    assert.match(out.text, /scoped to \[GET http:\/\/svc-b\.test\/items\/:id\]/)
    const plane = { hostDir: tempDir(t), mountedAt: '/kovo-shared' }
    const anchor = { origin: requireCanonicalOrigin(OTHER), oracle: null }
    const route = parseSourceOperationKey('GET /items/{id}')
    const basis = { kind: 'source_only' } as const
    appendSharedFact(plane, { seq: 1, workerId: 'w1', basis, text: 'x', route, ...anchor }, [])
    const line = readFileSync(join(plane.hostDir, SHARED_FACTS_FILE), 'utf8')
    assert.equal(JSON.parse(line).route, `GET ${OTHER}/items/:id`)
    assert.deepEqual(JSON.parse(line).basis, basis)
  })

  it('attach keeps it too', t => {
    const h = harness(t)
    h.run('lead', 'items', '--at', `${HANDLER}:1`, 'no owner check')
    const out = h.run('attach', '1', '--route', `GET ${OTHER}/items/{id}`)
    assert.equal(out.exitCode, 0, out.text)
    assert.equal(leadsOf(h).at(-1)![0], OTHER)
  })

  it('refuses an origin out of scope, unused or written after the text; nothing is posted', t => {
    const h = harness(t)
    for (const [flags, why] of [
      [['--route', `GET ${EVIL}/items/{id}`, 'x'], /out of scope/],
      [['--route', 'GET /items/{id}', '--origin', EVIL, 'x'], /out of scope/],
      [['--origin', OTHER, '--at', `${HANDLER}:1`, 'x'], /needs --route/],
      [['--route', 'GET /items/{id}', 'x', '--origin', OTHER], /before the text/],
    ] as const) {
      const out = h.run('lead', 'items', ...flags)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, why)
    }
    assert.deepEqual(leadsOf(h), [])
    assert.deepEqual(h.operations(), [])
  })
})

it('a refused address of the project reads as not covered, and any other one does not', () => {
  const allowed = new Set([requireCanonicalOrigin(TARGET)])
  const reasonOf = (path: string) => {
    const r = readScopedOperation({ method: 'GET', path }, null, allowed, new Set([OTHER]))
    return r.kind === 'refused' ? [r.code, r.reason] : assert.fail(r.kind)
  }
  const scope = `is out of scope; in-scope origins: ${TARGET}`
  assert.deepEqual(reasonOf(`${EVIL}/x`), ['out_of_scope_origin', `${EVIL} ${scope}`])
  const [code, reason] = reasonOf(`${OTHER}/rest/v1/items`)
  assert.equal(code, 'out_of_scope_origin')
  assert.equal(reason, `${OTHER} ${scope}${uncoveredNote(OTHER, new Set([OTHER]))}`)
  assert.match(reason!, /is an address of this project, but this run does not cover it/)
})

it('readScopedOperation refuses an origin that carries more than an origin, and two that disagree', () => {
  const allowed = new Set([TARGET, OTHER].map(requireCanonicalOrigin))
  const read = (path: string, named: string | null = null) => {
    const r = readScopedOperation({ method: 'GET', path }, named, allowed)
    return r.kind === 'refused' ? r.code : [r.kind, r.path]
  }
  assert.deepEqual(read('/x/{id}'), ['unqualified', '/x/{id}'])
  assert.deepEqual(read(`${OTHER}/x/{id}?a=b`), ['scoped', '/x/{id}?a=b'])
  assert.deepEqual(read(OTHER), ['scoped', '/'])
  assert.deepEqual(read(`${OTHER}?a=http://c.test/`), ['scoped', '/?a=http://c.test/'])
  assert.equal(read('http://user@svc-b.test/x'), 'invalid_origin')
  assert.equal(read('http://svc-b.test\\@evil.invalid/x'), 'invalid_origin')
  assert.equal(read('/x', `${OTHER}/api`), 'invalid_origin')
  assert.equal(read('/x', ''), 'invalid_origin')
  assert.equal(read(`${OTHER}/x`, TARGET), 'conflicting_origins')
  assert.equal(read('http://svc-b.test.evil.invalid/x'), 'out_of_scope_origin')
  assert.equal(read('http://svc-b.test:8443/x'), 'out_of_scope_origin')
})
