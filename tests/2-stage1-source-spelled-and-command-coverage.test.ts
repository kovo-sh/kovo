/**
 * Stage-1 open-work facts (Rung 1, hermetic, `$0`, < 5s) over the real source-route sink, surface ledger, adapter and hop
 * tap: source-spelled object writes lead the unsent sample, a declared `?command=` / `?action=` is an operation of its own,
 * persisted lead keys never carry one, and a negative note rules out only the instances it lists.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { ROOT_FOOTER_SAMPLE_OPS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { restActionQueryOf } from '../src/server/core/http/request-dispatch-identity.ts'
import {
  canonicalLeadOperationKey,
  parseCanonicalOperationKey,
  parseSourceOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { renderUnvisitedDirs } from '../src/server/engine/coding-swarm/live-source-dirs.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { RouteLedgerSettlement } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { renderOpSample } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { tappedHop } from './helpers/route-hops.ts'

const A = 'http://app-a.test'
const SOURCE = "router.patch('/resource/:id', update)\nrouter.post('/orders/:id', command)\n"

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'p67-2-'))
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
    adapter,
    register: (...rows: string[]) => {
      const out = sink.registerRoutes('w1', rows.map(r => `${r} routes.ts:1`).join('\n'))
      assert.equal(out.kind, 'registered', JSON.stringify(out))
    },
    declare: (...ops: string[]) =>
      adapter.seedDeclaredRoutes(
        ops.map(op => {
          const [method, pathTemplate] = op.split(' ') as [string, string]
          return { method, pathTemplate }
        }),
      ),
    send: (op: string, status = 200) => {
      const [method, path] = op.split(' ') as [string, string]
      const exchangeId = `x${++seq}`
      adapter.recordHop(
        tappedHop({ url: `${A}${path}`, persona: 'mia', exchangeId, method, status }),
      )
    },
    /** One kernel-judged round over the request it sent, through the production verdict recorder. */
    judge: (op: string) => {
      const [method, path] = op.split(' ') as [string, string]
      const id = `p${++seq}`
      factLog.recordExchange({
        exchangeId: id,
        actor: 'mia',
        url: `${A}${path}`,
        pathAndQuery: path,
        origin: A,
        method,
        status: 200,
        requestHeaders: {},
        responseHeaders: {},
        rawRequestBody: null,
        rawResponseBody: '{}',
      })
      const probe = {
        probeMethod: method,
        dispatch: '',
        wireRoute: new URL(path, A).pathname,
        probeAnchor: 'tagged',
        persona: 'mia',
        protocolOp: '',
        accessDecision: 'observed',
      } as const
      const failed = { confirmed: false, round: 1, failedStage: 'kernel_prove' } as const
      const oracle = { oracle: 'intra_tenant_rbac', reasonCode: 'probe_not_2xx' }
      const bumps: string[] = []
      const deps = { ledger, factLog, bump: (name: string) => void bumps.push(name) }
      recordProveVerdict(deps, { ...failed, ...oracle, decisive: { probe } }, id)
      assert.match(bumps.join(), /^surface\.prove_outcome\./)
    },
    ops: () => adapter.coverage().operations.map(o => `${o.op} ${o.state}`),
    unsent: () => adapter.coverage().unsent_mutating_ops.map(r => r.op),
    openSource: () => adapter.coverage().unproved_source_routes.map(r => r.op),
  }
}

describe('unsent_mutating_ops order', () => {
  it('a source-spelled object write leads any number of phantom collection writes', t => {
    const h = harness(t)
    const words = Array.from({ length: ROOT_FOOTER_SAMPLE_OPS + 2 }, (_, i) => 'x'.repeat(i + 1))
    h.declare(...words.map(w => `POST /phantom-${w}`), 'DELETE /phantom/{id}')
    // Every phantom sits on a path that already served a persona; the real write does not.
    for (const w of words) h.send(`GET /phantom-${w}`)
    h.register('POST /resource', 'PATCH /resource/:id')
    const unsent = h.unsent()
    assert.deepEqual(unsent.slice(0, 4), [
      'PATCH /resource/:id',
      'POST /resource',
      'DELETE /phantom/:id',
      'POST /phantom-x',
    ])
    assert.equal(unsent.length, words.length + 3, 'no row is dropped')
    const sample = renderOpSample(h.adapter.coverage().unsent_mutating_ops)
    assert.ok(sample.startsWith('[PATCH /resource/:id; '), sample)
  })

  it('a route whose words the anchored file does not spell gains no rank', t => {
    const h = harness(t)
    h.register('DELETE /xkqvbmztwpl/:id', 'POST /resource')
    assert.deepEqual(h.unsent(), ['POST /resource', 'DELETE /xkqvbmztwpl/:id'])
  })
})

describe('REST action queries', () => {
  const [APPROVE, REJECT] = ['approve', 'reject'].map(c => `POST /orders/:id?command=${c}`)

  it('restActionQueryOf reads literal command / action values of a write, nothing else', () => {
    const read = (method: string, path: string) => restActionQueryOf(method, new URL(path, A))
    assert.equal(read('POST', '/orders/7?page=2&command=approve&sort=asc'), '?command=approve')
    assert.equal(read('patch', '/orders/7?action=archive'), '?action=archive')
    for (const [method, path] of [
      ['POST', '/orders/7?page=2&sort=asc&filter=open&tab=all'],
      ['GET', '/orders/7?action=archive'],
      ['POST', '/orders/7?command=550e8400-e29b-41d4-a716-446655440000'],
      ['POST', '/orders/7?command=42'],
      ['POST', '/orders/7?command={cmd}'],
      ['POST', '/orders/7?command='],
      ['POST', '/index.php?action=archive'],
    ] as const)
      assert.equal(read(method, path), '', `${method} ${path}`)
  })

  it('judging one declared command leaves its sibling open, from source and from a spec', t => {
    for (const from of ['register', 'declare'] as const) {
      const h = harness(t)
      h[from]('POST /orders/:id?command=approve', 'POST /orders/:id?command=reject')
      assert.deepEqual(h.unsent(), [APPROVE, REJECT])
      h.send('POST /orders/7?command=approve&page=2')
      assert.deepEqual(h.ops(), [`${APPROVE} sent`, `${REJECT} unsent`])
      h.send('POST /orders/7?command=reject')
      h.judge('POST /orders/7?command=approve')
      const { unproved_single_persona_2xx: served } = h.adapter.coverage()
      assert.deepEqual(
        served.map(r => r.op),
        [REJECT],
      )
      assert.deepEqual(h.openSource(), from === 'register' ? [REJECT] : [])
      h.judge('POST /orders/7?command=reject')
      assert.deepEqual(h.adapter.coverage().unproved_single_persona_2xx, [])
    }
  })

  it('pagination, sort and undeclared actions collapse onto the bare operation', t => {
    const h = harness(t)
    h.register('POST /orders/:id?page=2&sort=asc', 'POST /orders/:id?sort=desc')
    for (const q of ['', '?page=2&sort=asc', '?page=3', '?command=made-up', '?action=zz'])
      h.send(`POST /orders/7${q}`)
    assert.deepEqual(h.ops(), ['POST /orders/:id sent'])
    h.judge('POST /orders/7?command=made-up')
    assert.deepEqual(h.openSource(), [])
  })

  it('a declared command keeps its row under the mount the app serves it at', t => {
    const h = harness(t)
    h.register('POST /orders/:id?command=approve', 'POST /orders/:id?command=reject')
    h.ledger.recordMount({ kind: 'served_spec', origin: A, path: '/api' })
    h.send('POST /orders/7?command=approve', 404)
    h.send('POST /api/orders/7?command=approve')
    h.judge('POST /api/orders/7?command=approve')
    assert.deepEqual(h.openSource(), ['POST /api/orders/:id?command=reject'])
    assert.deepEqual(h.unsent(), ['POST /api/orders/:id?command=reject'])
  })

  it('a checkpoint restores each command and still tells its requests apart', t => {
    const h = harness(t)
    h.register('POST /orders/:id?command=approve')
    const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(h.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    const ledger = new RunSurfaceLedger()
    ledger.restore(read.surface)
    const named = ledger.identityOf({
      origin: A,
      method: 'POST',
      path: '/orders/9?command=approve',
    })
    assert.ok(named.kind === 'identified')
    assert.equal(named.identity.operation.key, APPROVE)
  })

  it('a confirmation on the path still retires the anomaly of a declared command, never of another path', t => {
    const h = harness(t)
    h.register('POST /orders/:id?command=approve', 'POST /resource/:id?command=approve')
    const [orders, resource] = h.ledger.snapshot().operations.map(o => o.identity)
    const operation = parseCanonicalOperationKey('POST /orders/7?command=approve')
    assert.ok(orders && resource && operation)
    const retired: string[] = []
    const settlement = new RouteLedgerSettlement(orders.origin, name => void retired.push(name))
    for (const { origin, operation: op } of [orders, resource])
      assert.ok(settlement.admit('principal_split', { origin, route: op.key }))
    settlement.settle({
      kind: 'confirmed',
      operation,
      origin: orders.origin,
      targetPath: null,
      oracle: 'intra_tenant_rbac',
      reasonCode: null,
      scope: { kind: 'operation' },
    })
    assert.deepEqual(retired, ['wire_lead.retired.principal_split'])
  })

  it('persisted lead keys and board routes keep their format', () => {
    const raw = 'POST /orders/7?command=approve'
    assert.equal(canonicalLeadOperationKey('POST', '/orders/7?command=approve'), 'POST /orders/:id')
    assert.equal(parseCanonicalOperationKey(raw), 'POST /orders/:id')
    assert.equal(parseSourceOperationKey('POST /orders/{id}?command=approve'), 'POST /orders/:id')
  })
})

describe('raw facts, never gates', () => {
  it('unvisited_dirs stays a count, or unknown', () => {
    const share = { anchored: 0, total: 3, unvisited: ['a', 'b', 'c'] }
    assert.equal(renderUnvisitedDirs(share), 'unvisited_dirs=3')
    const untracked = { anchored: 0, total: null, unvisited: null }
    assert.equal(renderUnvisitedDirs(untracked), 'unvisited_dirs=unknown')
  })

  it('the Root brief and the plane README scope a negative note to the instances it lists', () => {
    const brief = renderRootBrief({
      target: A,
      targetMode: { kind: 'blackbox', liveBaseUrl: A },
      maxChildren: 2,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    for (const text of [brief, renderSharedPlaneReadme()]) {
      assert.match(text, /"dead" (or|\/) "skip"[^\n]* exact fixtures \/ object instances/)
      assert.match(text, /unsent_mutating_ops row [^\n]*untested/)
    }
  })
})
