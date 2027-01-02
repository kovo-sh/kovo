/**
 * Stage-2 coverage and rejection DX (Rung 1, hermetic, `$0`, < 5s, no internal mocks):
 *   - an exported-artifact round that creates its record in setup and updates it in `plant` still rejects on the grant
 *     window, and now names that create and the next move; following the move confirms on the same app;
 *   - a query parameter source declares as a branch is an operation of its own, and any other parameter is not;
 *   - a verdict answers its own proof family only.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  declaredBranchNamesOf,
  sentParamNamesOf,
} from '../src/server/core/http/request-dispatch-identity.ts'
import {
  canonicalLeadOperationKey,
  parseCanonicalOperationKey,
  parseSourceOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { singlePersonaOps, sourceOpenOps } from './helpers/open-rows.ts'

const TENANT = { owner: 'tenant-a', outsider: 'tenant-b' } as const
type Who = keyof typeof TENANT

/** Records with a create, an update and an export whose file is served to anyone. */
function recordsApp() {
  const secretOf = {
    owner: `s2_owner_${randomBytes(12).toString('hex')}`,
    outsider: `s2_outsider_${randomBytes(12).toString('hex')}`,
  }
  const records = new Map<string, { owner: Who; notes: string }>([
    ['77', { owner: 'outsider', notes: 'own' }],
  ])
  const files = new Map<string, string>()
  const route = (
    who: Who | null,
    method: string,
    path: string,
    notes: string,
  ): readonly [number, object | string] => {
    const file = files.get(path)
    if (method === 'GET' && file !== undefined) return [200, file]
    if (who === null) return [401, { error: 'login' }]
    if (method === 'POST' && path === '/api/records') {
      const id = String(100 + records.size)
      records.set(id, { owner: who, notes })
      return [201, { id }]
    }
    const [id = '', action] = path.replace('/api/records/', '').split('/')
    const record = records.get(id)
    if (record === undefined || record.owner !== who) return [404, { error: 'none' }]
    if (method === 'PATCH') record.notes = notes
    if (action === undefined) return [200, { id, notes: record.notes }]
    files.set(`/api/records/${id}/export.csv`, `id,notes\n${id},${record.notes}\n`)
    return [200, { url: `/api/records/${id}/export.csv` }]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = (Object.keys(TENANT) as Who[]).find(w => auth === `Bearer ${secretOf[w]}`) ?? null
      const raw = Buffer.concat(chunks).toString('utf8')
      const notes = raw === '' ? '' : String((JSON.parse(raw) as { notes?: string }).notes ?? '')
      const [status, out] = route(who, req.method ?? 'GET', req.url ?? '/', notes)
      const csv = typeof out === 'string'
      res.writeHead(status, {
        'content-type': csv ? 'text/csv' : 'application/json',
        ...(csv ? { 'content-disposition': 'attachment' } : {}),
      })
      res.end(csv ? out : JSON.stringify(out))
    })
  }
  return { handler, secretOf }
}

const NOTES = "kovo.mint('mutationCanary', { format: 'slug' })"
const CREATE_THEN_UPDATE = `const made = await kovo.setup(() => owner.fetch('/api/records', { method: 'POST', json: { notes: 'x' } }))
const rec = '/api/records/' + (await made.json()).id
await kovo.control('plant', () => owner.fetch(rec, { method: 'PATCH', json: { notes: ${NOTES} } }))`
const CREATE_IS_PLANT = `const made = await kovo.control('plant', () => owner.fetch('/api/records', { method: 'POST', json: { notes: ${NOTES} } }))
const rec = '/api/records/' + (await made.json()).id`

async function proveExport(t: TestContext, plant: string, afterPlant = '') {
  const { handler, secretOf } = recordsApp()
  const listener = await listenDisposable(t, handler)
  const { host, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  return host.runProofScript({
    oracle: 'exported_artifact_download',
    script: `const owner = kovo.user('owner')
await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
${plant}
${afterPlant}
await kovo.control('sourceReadBefore', () => owner.fetch(rec))
const ex = await kovo.control('exportTrigger', () => owner.fetch(rec + '/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch(rec))
const { url } = await ex.json()
await kovo.probe(() => kovo.users.anon.fetch(url))
`,
  })
}

/** The rejection's witness and the round's one exchange that sent `method path`. */
function rejection(out: Awaited<ReturnType<typeof proveExport>>, method: string, path: string) {
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
  assert.match(String(out.hint), /artifact_grant_window_intruded/)
  const { witness } = out.rejectionFacts as ProveRejectionFacts
  assert.ok(witness?.kind === 'primitive' || witness?.kind === 'obligation')
  const sent = (out.timeline ?? []).filter(e => e.method === method && e.path === path)
  assert.equal(sent.length, 1, JSON.stringify(out.timeline))
  assert.ok(witness.fact?.kind === 'grant_window_intruder', JSON.stringify(witness))
  assert.deepEqual(witness.fact.intruders, [
    { exchangeId: sent[0]!.exchangeId, persona: 'owner', method, path },
  ])
  return { witness, fact: witness.fact }
}

describe('exported artifact: the grant-window reject names its intruder', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('a create in setup, updated in plant: still rejected, naming that create and the next move', async t => {
    const { witness, fact } = rejection(
      await proveExport(t, CREATE_THEN_UPDATE),
      'POST',
      '/api/records',
    )
    assert.equal(witness.kind, 'primitive')
    assert.equal(witness.nextMove, fact.nextMove)
    assert.match(fact.nextMove, /^make the initial create itself the plant/)
  })

  it('the next move works: the create as the plant confirms on the same app', async t => {
    const out = await proveExport(t, CREATE_IS_PLANT)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })

  it('a write between plant and probe: still rejected, naming that write', async t => {
    const extra = "await owner.fetch('/api/records/1', { method: 'PATCH', json: { notes: 'y' } })"
    const out = await proveExport(t, CREATE_IS_PLANT, extra)
    const { witness, fact } = rejection(out, 'PATCH', '/api/records/1')
    assert.equal(witness.kind, 'obligation')
    assert.match(fact.nextMove, /^send the listed request after the probe/)
  })
})

const A = 'http://app-a.test'
const SOURCE = `router.get('/items/new', req => {
  if (req.query.source_id) return copyItem(req)
  if (req.query.template_id) return fromTemplate(req)
})
router.get('/items/:id', show)
`

function surface(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 's2-cov-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(repoRoot)
  writeFileSync(join(repoRoot, 'routes.ts'), SOURCE)
  const ledger = new RunSurfaceLedger()
  const factLog = new HostFactLog()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  const sink = new SourceRouteSink()
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  sink.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  let seq = 0
  return {
    ledger,
    register: (...rows: string[]) =>
      sink.registerRoutes('w1', rows.map(r => `${r} routes.ts:1`).join('\n')),
    /** Rows an earlier session's checkpoint may still hold: the sink no longer splits a route by parameter name. */
    declareBranches: (...ops: string[]) => {
      const rows = ops.map(op => ({ method: op.split(' ')[0]!, pathTemplate: op.split(' ')[1]! }))
      assert.equal(adapter.declareSource(rows).size, rows.length)
    },
    inputs: (path: string) => {
      const named = ledger.identityOf({ origin: A, method: 'GET', path })
      assert.ok(named.kind === 'identified')
      return ledger.paramsAt(named.identity.key).declaredParams.map(p => `${p.plane}:${p.name}`)
    },
    send: (path: string, method = 'GET') =>
      adapter.recordHop(
        tappedHop({
          url: `${A}${path}`,
          persona: 'mia',
          exchangeId: `x${++seq}`,
          method,
          status: 200,
        }),
      ),
    /** One kernel-rejected round over the request it sent, through the production verdict recorder. */
    reject: (path: string, oracle = 'intra_tenant_rbac', reasonCode = 'public_operation_veto') => {
      const exchangeId = `p${++seq}`
      factLog.recordExchange({
        exchangeId,
        actor: 'mia',
        url: `${A}${path}`,
        pathAndQuery: path,
        origin: A,
        method: 'GET',
        status: 200,
        requestHeaders: {},
        responseHeaders: {},
        rawRequestBody: null,
        rawResponseBody: '{}',
      })
      const probe = {
        probeMethod: 'GET',
        dispatch: '',
        wireRoute: new URL(path, A).pathname,
        probeAnchor: 'tagged',
        persona: 'mia',
        protocolOp: '',
        accessDecision: 'observed',
      } as const
      const bumps: string[] = []
      recordProveVerdict(
        {
          ...{ ledger, factLog, servedIdParamsOf: servedIdParamsReader(factLog) },
          bump: name => void bumps.push(name),
        },
        {
          ...({ confirmed: false, round: 1, failedStage: 'kernel_prove' } as const),
          ...{ oracle, reasonCode, decisive: { probe } },
        },
        exchangeId,
      )
      assert.match(bumps.join(), /^surface\.prove_outcome\./)
      const proofs = ledger.snapshot().operations.flatMap(o => o.proofs)
      assert.ok(
        proofs.some(p => p.oracle === oracle && p.verdict.kind === 'kernel_judged'),
        JSON.stringify(proofs),
      )
    },
    ops: () => adapter.coverage().operations.map(o => `${o.op} ${o.state}`),
    openSource: () => sourceOpenOps(adapter.coverage()),
    openServed: () => singlePersonaOps(adapter.coverage().open_operations),
    /** The families still open on each open row. */
    outstanding: () =>
      adapter.coverage().open_operations.map(r => [openOpOf(r), r.outstandingProofFamilies]),
  }
}

const [BY_SOURCE, BY_TEMPLATE] = ['GET /items/new?source_id', 'GET /items/new?template_id'] as const

describe('source-declared query-parameter branches', () => {
  it('judging ?source_id retires only ?source_id', t => {
    const s = surface(t)
    s.declareBranches(BY_SOURCE, BY_TEMPLATE)
    assert.deepEqual(s.ops(), [`${BY_SOURCE} unsent`, `${BY_TEMPLATE} unsent`])
    s.send('/items/new?source_id=41&page=2')
    assert.deepEqual(s.ops(), [`${BY_SOURCE} acted`, `${BY_TEMPLATE} unsent`])
    s.send('/items/new?template_id=9')
    s.reject('/items/new?source_id=41')
    assert.deepEqual(s.openSource(), [BY_TEMPLATE])
    assert.deepEqual(s.openServed(), [BY_TEMPLATE])
    s.reject('/items/new?sort=asc&template_id=9')
    assert.deepEqual(s.openSource(), [])
  })

  it('one source row naming both parameters declares two inputs of one operation, never two branches', t => {
    const s = surface(t)
    s.register('GET /items/new?template_id&source_id')
    assert.deepEqual(s.ops(), ['GET /items/new unsent'])
    assert.deepEqual(s.inputs('/items/new'), ['query:template_id', 'query:source_id'])
  })

  it('a request naming neither branch, or both, is the bare path and retires neither', t => {
    const s = surface(t)
    s.declareBranches(BY_SOURCE, BY_TEMPLATE)
    for (const query of ['', '?page=2', '?source_id=1&template_id=2']) {
      s.send(`/items/new${query}`)
      s.reject(`/items/new${query}`)
    }
    assert.deepEqual(s.ops(), [
      `${BY_SOURCE} unsent`,
      `${BY_TEMPLATE} unsent`,
      'GET /items/new acted',
    ])
    assert.deepEqual(s.openSource(), [BY_SOURCE, BY_TEMPLATE])
  })

  it('pagination, sort and undeclared parameters collapse onto the bare operation', t => {
    const s = surface(t)
    s.register('GET /items/:id?page=2')
    for (const query of ['', '?page=3', '?sort=desc&filter=a', '?sort=asc', '?source_id=4'])
      s.send(`/items/7${query}`)
    assert.deepEqual(s.ops(), ['GET /items/:id acted'])
  })

  it('a pair source declares on a read is its own operation', t => {
    const s = surface(t)
    s.register('GET /items/:id?page=2&sort=asc', 'GET /items/:id?filter=open')
    s.send('/items/7?page=3&filter=open')
    assert.deepEqual(s.ops().toSorted(), [
      'GET /items/:id?filter=open acted',
      'GET /items/:id?sort=asc unsent',
    ])
  })

  it('an input the anchored file never spells is refused by name, beside the valid row', t => {
    const s = surface(t)
    const out = s.register(BY_SOURCE, 'GET /items/new?invented')
    assert.ok(out.kind === 'registered')
    assert.match(
      out.refusedRows.join(),
      /^row 2: routes\.ts never spells the query parameter 'invented'/,
    )
    assert.deepEqual(s.ops(), ['GET /items/new unsent'])
    assert.deepEqual(s.inputs('/items/new'), ['query:source_id'])
    assert.equal(s.register('GET /items/new?invented').kind, 'refused')
  })

  it('a branch keeps its row under the mount the app serves it at, and across a checkpoint', t => {
    const s = surface(t)
    s.declareBranches(BY_SOURCE, BY_TEMPLATE)
    s.ledger.recordMount({ kind: 'served_spec', origin: A, path: '/api' })
    s.send('/api/items/new?source_id=1')
    assert.ok(s.ops().includes('GET /api/items/new?source_id acted'), s.ops().join())
    const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    const restored = new RunSurfaceLedger()
    restored.restore(read.surface)
    const named = restored.identityOf({
      origin: A,
      method: 'GET',
      path: '/items/new?template_id=3',
    })
    assert.ok(named.kind === 'identified')
    assert.equal(named.identity.operation.key, BY_TEMPLATE)
  })

  it('only names are read, never a value; persisted lead and board keys never carry one', () => {
    const url = new URL('/items/new?source_id=41&page&source_id=2&%7Bx%7D=1', A)
    assert.deepEqual(sentParamNamesOf(url), ['page', 'source_id'])
    assert.deepEqual(declaredBranchNamesOf(url), ['page'])
    const form = new URL('/items?filter[owner_id]=41&items[]=3&row[42]=x&filter%5Bteam%5D', A)
    assert.deepEqual(sentParamNamesOf(form), ['filter[owner_id]', 'filter[team]', 'items[]'])
    assert.deepEqual(declaredBranchNamesOf(form), ['filter[team]'])
    const path = '/items/new?source_id'
    assert.equal(canonicalLeadOperationKey('GET', path), 'GET /items/new')
    assert.equal(parseCanonicalOperationKey(`GET ${path}`), 'GET /items/new')
    assert.equal(parseSourceOperationKey(`GET ${path}`), 'GET /items/new')
  })
})

describe('a verdict retires its own proof family only', () => {
  const OP = 'GET /items/:id'
  const EVERY = ['authz', 'input_execution', 'header_contract', 'disclosure']

  it('a rejected header / redirect proof leaves access control and input execution open', t => {
    const s = surface(t)
    s.register(OP)
    s.send('/items/7')
    s.reject('/items/7', 'header_contract')
    assert.deepEqual(s.openSource(), [OP])
    assert.deepEqual(s.openServed(), [OP])
    assert.deepEqual(s.outstanding(), [[OP, ['authz', 'input_execution', 'disclosure']]])
  })

  it('access control and input execution each retire on their own verdict', t => {
    const s = surface(t)
    s.register(OP)
    s.send('/items/7')
    declareClosedSchema(s.ledger, A, 'GET /items/7')
    assert.deepEqual(s.outstanding(), [[OP, EVERY]])
    s.reject('/items/7', 'xss_stored')
    assert.deepEqual(s.outstanding(), [[OP, EVERY]], 'another input sink is still untried')
    const confirmed = s.ledger.recordProve({
      ...{ origin: A, method: 'GET', path: '/items/7', oracle: 'xss_stored', persona: 'anonymous' },
      ...{ attestedOwners: [], wireObservedServedIdParams: [], ...closingVerdictOf('xss_stored') },
    })
    assert.equal(confirmed.kind, 'recorded')
    assert.deepEqual(s.openSource(), [OP], 'a script-execution verdict says nothing about access')
    assert.deepEqual(s.outstanding(), [[OP, ['authz', 'header_contract', 'disclosure']]])
    s.reject('/items/7')
    assert.deepEqual([s.openSource(), s.openServed()], [[], []])
    s.reject('/items/7', 'header_contract')
    assert.deepEqual(s.outstanding(), [[OP, ['disclosure']]])
    s.reject('/items/7', 'sensitive_disclosure')
    assert.deepEqual(s.outstanding(), [])
  })

  it('an access-control verdict alone keeps the operation listed as open for input execution', t => {
    const s = surface(t)
    s.register(OP)
    s.send('/items/7')
    s.reject('/items/7')
    assert.deepEqual([s.openSource(), s.openServed()], [[], []])
    assert.deepEqual(s.outstanding(), [[OP, ['input_execution', 'header_contract', 'disclosure']]])
  })
})
