/**
 * Discovery / broker seam wiring: RouteGuardIR (`code-routes`) surface persisted before Phase-0 completes,
 * repo-relative `codeLocation`s, the production `OriginBudgetBreaker`, `OperationLedger` -> endpoints fold,
 * and the worker TS-AST `apiSurface` (tRPC link bases + read-only APQ hashes) reaching Phase-0.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { decodeOperationIntent, operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { BrokerHttpRequest, Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { resolveRunOriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { extractCodeRoutesDelta, repoQualifiedPath, repoRelativeCodeLocation } from '../src/server/discovery/providers/code-routes.ts'
import { foldOperationLedgerIntoSurface } from '../src/server/discovery/providers/index.ts'
import { NEUTRAL_ENDPOINT_RISK } from '../src/server/discovery/providers/phase0/surface-classifier.ts'
import { isSdlSourcePath } from '../src/server/discovery/providers/phase0/static-routes.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { createBroker } from '../src/server/execution.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import type { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, makeTempDir, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app.seam.test'
const MOUNT = 'local/c433edf3b24fc1f6'

/** Declared-spec route IR input (the `code-routes` provider projects repo OpenAPI documents). */
const OPENAPI_YAML = `openapi: 3.0.0
info:
  title: seam
  version: '1'
paths:
  /api/v1/users/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
      responses: {}
  /api/v1/users:
    post:
      responses: {}
`

const EXPRESS_APP = `import express from 'express'
const app = express()
app.get('/api/health', (req, res) => res.json({ ok: true }))
app.delete('/api/orders/:orderId', (req, res) => res.json({ deleted: req.params.orderId }))
export default app
`

function grantFor(origins: readonly string[]): Grant {
  const allowed = new Set(origins)
  return {
    runId: 'seam-fix', scopeRevision: 1, tier: 1, allowLocalLab: true, origin: origins[0], maxRpsPerOrigin: 1000,
    canRead: (origin: string) => allowed.has(origin), canWrite: () => false, canUseAuth: () => false, audit: () => undefined,
  } as unknown as Grant
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), content, 'utf8')
  }
}

function withTestEnv(t: TestContext, key: string, value: string): void {
  const env = withEnv({ [key]: value })
  t.after(() => env[Symbol.dispose]())
}

function recordLedger(runId: string, url: string, method: string, disposition: 'sent' | 'denied_policy' | 'failed_network', body: string | null = null, contentType = 'application/json'): void {
  const intent = decodeOperationIntent({ url: new URL(url), method, headers: body ? { 'content-type': contentType } : {}, body, secrets: [] })
  operationLedgerForRun(runId).record(intent, { persona: null, stateId: 'state0', disposition, source: 'wire', ...(disposition === 'denied_policy' ? { denyReason: 'write_tier' } : {}) })
}

describe('discovery/broker seam wiring', () => {
  test('code-routes yields an empty delta for a spec-free repository and repo-relative code locations never double the mount prefix', t => {
    const signal = new AbortController().signal
    const specFree = makeTempDir(t, 'seam-spec-free-')
    writeTree(specFree, { 'README.md': '# x' })
    const nonSpec = extractCodeRoutesDelta({ root: specFree }, [ORIGIN], signal)
    assert.deepEqual(nonSpec, { endpoints: [], params: [], truncations: [] })

    const loc = repoRelativeCodeLocation(`${MOUNT}/apps/web/app/api/route.ts`, ['acme/api', MOUNT])
    assert.deepEqual(loc, { repo: MOUNT, file: 'apps/web/app/api/route.ts' })
    assert.equal(repoQualifiedPath(loc), `${MOUNT}/apps/web/app/api/route.ts`)
    const unmounted = repoRelativeCodeLocation('packages/server/main.ts', [MOUNT])
    assert.deepEqual(unmounted, { repo: 'packages', file: 'packages/server/main.ts' })
    assert.equal(repoQualifiedPath(unmounted), 'packages/server/main.ts')
  })

  test('the repo-root walk projects declared RouteGuardIR records onto the single approved origin', t => {
    const root = makeTempDir(t, 'seam-declared-')
    writeTree(root, { [`${MOUNT}/openapi.yaml`]: OPENAPI_YAML })
    const delta = extractCodeRoutesDelta({ root }, [ORIGIN], new AbortController().signal)
    const ep = delta.endpoints.find(e => e.method === 'GET' && e.routeTemplate === '/api/v1/users/:id')
    assert.ok(ep, 'RouteGuardIR record projected onto the delta')
    assert.equal(ep.code.file, `${MOUNT}/openapi.yaml`)
    assert.ok(delta.params.some(p => p.routeTemplate === '/api/v1/users/:id' && p.name === 'id' && p.location === 'path'))
  })

  test('operation-ledger fold: sent + denied rows land at their true origin; failed / out-of-scope rows never do', t => {
    const runId = 'seam-ledger-run'
    t.after(() => runAllRunDisposers(runId))
    const API = 'http://api.seam.test'
    recordLedger(runId, `${API}/v2/invoices/42?expand=lines`, 'GET', 'sent')
    recordLedger(runId, `${ORIGIN}/api/admin/users`, 'POST', 'denied_policy', JSON.stringify({ email: 'x', roleId: 1 }))
    recordLedger(runId, `${ORIGIN}/api/flaky`, 'GET', 'failed_network')
    recordLedger(runId, 'http://evil.example/collect', 'POST', 'sent', JSON.stringify({ a: 1 }))
    recordLedger(runId, `${ORIGIN}/graphql`, 'POST', 'sent', JSON.stringify({ query: 'query Q($v: ID!) { node(id: $v) { id } }', variables: { v: '1' } }))
    const endpoints: string[] = []
    const params: string[] = []
    const storage = {
      upsertEndpoint: (input: { origin: string; method: string; pathTemplate: string; source: string }) => {
        endpoints.push(`${input.origin} ${input.method} ${input.pathTemplate} ${input.source}`)
        return { id: `ep-${endpoints.length}` }
      },
      upsertEndpointParam: (input: { location: string; name: string; source: string; isObjectId?: boolean }) => { params.push(`${input.location}:${input.name}:${input.source}:${String(input.isObjectId)}`) },
      event: () => undefined,
    } as unknown as Pick<Store, 'upsertEndpoint' | 'upsertEndpointParam' | 'event'>
    const fold = foldOperationLedgerIntoSurface({
      storage, runId, origins: [ORIGIN, API], grant: grantFor([ORIGIN, API]), signal: new AbortController().signal,
    })
    assert.deepEqual(endpoints.sort(), [
      `${API} GET /v2/invoices/:id spa_crawl`,
      `${ORIGIN} POST /api/admin/users spa_crawl`,
      `${ORIGIN} POST /graphql spa_crawl`,
      `${ORIGIN} POST /graphql#gql:query:node spa_crawl`,
    ])
    assert.deepEqual(params.sort(), ['json:email:operation_ledger:false', 'json:roleId:operation_ledger:false', 'query:expand:operation_ledger:false'], 'GraphQL variables never become top-level params')
    assert.deepEqual(fold, { rows: 5, endpoints: 4, params: 3, truncated: false })
  })

  test('operation-ledger fold keeps every multiplexed operation on one URL as its own endpoint row', async t => {
    const { storage } = makeStore(t, 'seam-ledger-multiplexed-db-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 1 })
    const runId = setup.runId
    t.after(() => runAllRunDisposers(runId))
    const gql = (query: string) => JSON.stringify({ query })
    recordLedger(runId, `${ORIGIN}/graphql`, 'POST', 'sent', gql('query { invoices { id } }'))
    recordLedger(runId, `${ORIGIN}/graphql`, 'POST', 'denied_policy', gql('mutation { deleteInvoice(id: 1) { id } }'))
    recordLedger(runId, `${ORIGIN}/graphql`, 'POST', 'sent', gql('mutation { refundInvoice(id: 1) { id } }'))
    const rpc = (method: string, id: number) => JSON.stringify({ jsonrpc: '2.0', method, params: { id: 3 }, id })
    recordLedger(runId, `${ORIGIN}/rpc`, 'POST', 'sent', rpc('invoice.get', 1))
    recordLedger(runId, `${ORIGIN}/rpc`, 'POST', 'sent', rpc('invoice.void', 2))
    // clean twins: REST and path-encoded tRPC rows already carry their operation in the path (no `#<opId>` row)
    recordLedger(runId, `${ORIGIN}/api/trpc/invoice.list`, 'GET', 'sent')
    recordLedger(runId, `${ORIGIN}/api/invoices/7`, 'PATCH', 'sent', JSON.stringify({ status: 'paid' }))
    const fold = foldOperationLedgerIntoSurface({
      storage, runId, origins: [ORIGIN], grant: grantFor([ORIGIN]), signal: new AbortController().signal,
    })
    const rows = storage.listEndpoints(runId, { limit: 500 }).map(ep => `${ep.method} ${ep.pathTemplate}`).sort()
    assert.deepEqual(rows, [
      'GET /api/trpc/invoice.list',
      'PATCH /api/invoices/:id',
      'POST /graphql',
      'POST /graphql#gql:mutation:deleteInvoice',
      'POST /graphql#gql:mutation:refundInvoice',
      'POST /graphql#gql:query:invoices',
      'POST /rpc',
      'POST /rpc#jsonrpc:invoice.get',
      'POST /rpc#jsonrpc:invoice.void',
    ])
    assert.deepEqual(fold, { rows: 7, endpoints: 9, params: 1, truncated: false })
    const byId = new Map(storage.listEndpoints(runId, { limit: 500 }).map(ep => [ep.id, `${ep.method} ${ep.pathTemplate}`]))
    const params = storage.listEndpointParams(runId).map(p => `${byId.get(p.endpointId)} ${p.name}@${p.location}`)
    assert.deepEqual(params, ['PATCH /api/invoices/:id status@json'], 'operation variables never become params')
  })

  test('Phase-0 persists RouteGuardIR + ledger surface BEFORE completion, repo-relative codeLocations', async t => {
    const reposDir = makeTempDir(t, 'seam-repos-')
    writeTree(reposDir, {
      [`${MOUNT}/openapi.yaml`]: OPENAPI_YAML,
      [`${MOUNT}/apps/api/src/app.ts`]: EXPRESS_APP,
      [`${MOUNT}/package.json`]: JSON.stringify({ name: 'seam', dependencies: { express: '^4' } }),
    })
    const staticSnapshot = buildStaticWorkspaceSnapshot(reposDir, { maxFiles: 50, retainSource: isSdlSourcePath })
    const { storage } = makeStore(t, 'seam-phase0-db-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 1 })
    t.after(() => runAllRunDisposers(setup.runId))
    recordLedger(setup.runId, `${ORIGIN}/api/ledger-only/7`, 'PATCH', 'denied_policy', JSON.stringify({ status: 'x' }))

    const order: string[] = []
    const traced = new Proxy(storage, {
      get: (target, prop, recv) => {
        const value = Reflect.get(target, prop, recv)
        if (prop === 'updateRunPhase0Completed') return (...args: unknown[]) => { order.push('phase0_completed'); return (value as (...a: unknown[]) => unknown).apply(target, args) }
        if (prop === 'upsertEndpointParam') return (input: { source: string }) => { if (input.source === 'code-routes') order.push('code_routes_param'); return (value as (i: unknown) => unknown).call(target, input) }
        return typeof value === 'function' ? value.bind(target) : value
      },
    }) as Store

    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => ({
        origin: req.origin, method: req.method, pathAndQuery: req.pathAndQuery, status: 200, mediaType: 'text/html',
        respHeaders: { 'content-type': 'text/html' }, reqHeaders: {}, body: '<html></html>', bodyPreview: '<html></html>',
        bodySha256: '0'.repeat(64), bodyBytes: 13, bodyTruncated: false, redirectPaths: [], redirectOrigins: [],
        finalOrigin: req.origin, finalPathAndQuery: req.pathAndQuery, personaHandle: null,
      }),
    } as unknown as RequestBroker
    const exchanges: string[] = []
    await runPhase0Recon({
      storage: traced, runId: setup.runId, scopeRevision: setup.run.scopeRevision, tier: 1, origins: [ORIGIN], reposDir, staticSnapshot,
      broker, browser: null, personas: [], assignmentId: 'asg-seam-phase0', grant: grantFor([ORIGIN]),
      signal: AbortSignal.timeout(30_000), budgetRequests: 400,
      onExchange: ex => { exchanges.push(`${ex.method} ${ex.pathAndQuery}`); return 'ex-1' },
    })
    const fold = storage.eventsAfter(setup.runId, 0, 5_000).find(e => e.kind === 'phase0.surface_fold')
    const persisted = (typeof fold?.detail === 'string' ? JSON.parse(fold.detail) : fold?.detail) as
      | { spi: { endpoints: number }; ledger: { endpoints: number } }
      | undefined
    assert.deepEqual(exchanges, ['GET /'], 'a self-served 2xx root needs no calibration probe')

    // (1) RouteGuardIR surface is persisted before Phase-0 is marked complete.
    const completedAt = order.indexOf('phase0_completed')
    assert.ok(completedAt > 0 && order.slice(0, completedAt).includes('code_routes_param'), order.join(','))
    assert.ok((persisted?.spi.endpoints ?? 0) > 0, JSON.stringify(persisted))
    const endpoints = storage.listEndpoints(setup.runId, { limit: 500 })
    const ginUser = endpoints.find(ep => ep.method === 'GET' && ep.pathTemplate === '/api/v1/users/:id')
    assert.ok(ginUser, 'code-routes endpoint persisted')
    assert.deepEqual({ repo: ginUser.codeLocation?.repo, file: ginUser.codeLocation?.file }, { repo: MOUNT, file: 'openapi.yaml' })
    const idParam = storage.listEndpointParams(setup.runId)
      .find(p => p.endpointId === ginUser.id && p.name === 'id' && p.location === 'path')
    assert.ok(idParam, 'repo-declared path param persisted')
    assert.equal(idParam.isObjectId, true, 'repo-declared path slot carries the same object-id fact as project OpenAPI specs')

    // (2) Every recorded codeLocation is repo-relative (declared spec via code-routes), never `local/<hash>/...`;
    // framework source files are never crawled for routes (agents read source with rg / ast-grep instead).
    const located = endpoints.filter(ep => ep.codeLocation)
    assert.ok(located.length > 0, 'repo-located routes persisted')
    assert.ok(!endpoints.some(ep => ep.pathTemplate === '/api/orders/:orderId'), 'no framework-crawled source route')
    for (const ep of located) {
      assert.equal(ep.codeLocation!.repo, MOUNT, `${ep.method} ${ep.pathTemplate}`)
      assert.ok(!ep.codeLocation!.file.startsWith('local/'), `${ep.method} ${ep.pathTemplate}: ${ep.codeLocation!.file}`)
    }

    // (3) Phase-0 rows carry no magic rank (ordering is the reasoning layer's job).
    assert.deepEqual([...new Set(endpoints.map(ep => ep.riskScore))], [NEUTRAL_ENDPOINT_RISK])

    // (4) The operation ledger folds into endpoints (true origin, denied intent included).
    assert.ok(endpoints.some(ep => ep.method === 'PATCH' && ep.pathTemplate === '/api/ledger-only/:id' && ep.source === 'spa_crawl'))
    assert.ok((persisted?.ledger.endpoints ?? 0) >= 1)
  })

  test('production createBroker constructs the run-scoped OriginBudgetBreaker (pre-dial wire budget + tarpit)', async t => {
    const server = createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok') })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => server.close())
    withTestEnv(t, 'KOVO_NETWORK_FIXTURE', `http://127.0.0.1:${(server.address() as AddressInfo).port}`)
    const { storage } = makeStore(t, 'seam-broker-db-')
    const broker = createBroker({ storage, canaryBroker: new CanaryBroker({ storage }) })
    const runId = 'seam-broker-run'
    t.after(() => runAllRunDisposers(runId))
    assert.equal(resolveRunOriginBudgetBreaker(runId), undefined)
    const origin = 'https://app.example.com'
    const out = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/', runId }, grantFor([origin]), AbortSignal.timeout(5_000))
    assert.equal(out.status, 200)
    const breaker = resolveRunOriginBudgetBreaker(runId)
    assert.ok(breaker, 'a real production dial registers the run-scoped breaker')
    assert.ok(breaker.remaining(origin) < 5_000, 'the dial was debited from the per-origin wire budget')
  })
})
