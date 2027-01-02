/**
 * Content-addressed blob GC must count request-body references (`req_body_artifact_id`) as
 * live references, exactly like response-body references (`body_artifact_id`):
 *  - retention pruning (`pruneExchanges`) must not unlink a blob a retained exchange still uses
 *    as its request body, and must GC the request-body blobs of pruned exchanges;
 *  - `deleteRun` must not unlink a tenant-partitioned blob a surviving sibling run of the same
 *    tenant still uses as a request body.
 *
 * Plus the initial-insert wiring: the broker's redacted `reqBody` projection (real 127.0.0.1 H1 dispatch) and the
 * live-seam browser's `onExchange` persist through the canonical `recordWireExchange` into `reqBodyArtifactId` at row
 * insertion — writes (POST/PATCH/PUT, redirected) store a scrubbed blob, bodyless requests stay `null`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after, before } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type {
  PlaywrightBrowserLike,
  PlaywrightContext,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { artifactShardFile, tenantBlobFile } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { withEnv } from './helpers/with-env.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

const ORIGIN = 'https://blob-gc.example.test'

function makeTempStore(t: test.TestContext): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-blob-gc-req-'))
  const store = new Store(dir)
  t.after(() => {
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

function approvedRun(store: Store, projectId: string) {
  const created = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'Blob GC', capabilityTier: 2 }),
  )
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    saveProject: true,
    capabilityTier: 2,
  })
  const run = store.run(created.id)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'GC Worker', 'Blob GC')
  return { run, worker }
}

function newProj(store: Store, tenantId?: string) {
  const proj = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Blob GC App',
      seeds: [ORIGIN],
    }),
  )
  if (tenantId) store.setProjectTenant(proj.id, tenantId)
  return proj
}

function exchange(
  store: Store,
  ctx: ReturnType<typeof approvedRun>,
  pathAndQuery: string,
  body: string,
  reqBody?: string,
) {
  const ex = store.recordExchange({
    runId: ctx.run.id,
    assignmentId: ctx.worker.id,
    scopeRevision: ctx.run.scopeRevision,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [],
    method: 'POST',
    pathAndQuery,
    status: 200,
    mediaType: 'application/json',
    reqHeaders: { 'content-type': 'application/json' },
    respHeaders: { 'content-type': 'application/json' },
    body,
    extent: 'whole',
    durationMs: 3,
  })
  const req = reqBody ? store.recordExchangeRequestBody(ctx.run.id, ex.id, reqBody) : null
  return {
    id: ex.id,
    bodyArtifactId: ex.bodyArtifactId!,
    reqBodyArtifactId: req?.artifactId ?? null,
  }
}

test('retention prune keeps a blob still referenced as a retained exchange request body', t => {
  const { dir, store } = makeTempStore(t)
  const ctx = approvedRun(store, newProj(store).id)
  const shared = JSON.stringify({ shared: 'response-of-old-request-of-new' })
  const old = exchange(store, ctx, '/api/old', shared, JSON.stringify({ only: 'old-request' }))
  const kept = exchange(store, ctx, '/api/new', JSON.stringify({ fresh: 'response' }), shared)
  assert.equal(kept.reqBodyArtifactId, old.bodyArtifactId, 'content-addressed blob is shared')
  assert.ok(old.reqBodyArtifactId)
  const sharedFile = artifactShardFile(dir, ctx.run.id, old.bodyArtifactId, 'blobs')
  const oldReqFile = artifactShardFile(dir, ctx.run.id, old.reqBodyArtifactId, 'blobs')
  assert.ok(existsSync(sharedFile) && existsSync(oldReqFile))

  const result = store.pruneExchanges({ runId: ctx.run.id, keepLatest: 1 })
  assert.equal(result.exchanges, 1)
  assert.equal(
    existsSync(sharedFile),
    true,
    'blob referenced via req_body_artifact_id must survive',
  )
  assert.equal(store.readBlob(kept.reqBodyArtifactId!, ctx.run.id), shared)
  assert.equal(existsSync(oldReqFile), false, 'pruned exchange request-body blob is GC candidate')
  assert.equal(result.blobs, 1)
})

test('deleteRun keeps a tenant blob still referenced as a sibling run request body', t => {
  const { dir, store } = makeTempStore(t)
  const tenant = 'tenant-blob-gc'
  const proj = newProj(store, tenant)
  const runA = approvedRun(store, proj.id)
  const runB = approvedRun(store, proj.id)
  const shared = JSON.stringify({ shared: 'response-in-A-request-in-B' })
  const a = exchange(store, runA, '/api/a', shared, JSON.stringify({ only: 'run-a-request' }))
  const b = exchange(store, runB, '/api/b', JSON.stringify({ b: 'response' }), shared)
  assert.equal(b.reqBodyArtifactId, a.bodyArtifactId)
  const sharedFile = tenantBlobFile(dir, tenant, a.bodyArtifactId)
  const aReqFile = tenantBlobFile(dir, tenant, a.reqBodyArtifactId!)
  assert.ok(existsSync(sharedFile) && existsSync(aReqFile))

  store.command({ requestId: randomUUID(), runId: runA.run.id, action: 'stop' })
  assert.equal(store.deleteRun(runA.run.id).deleted, true)
  assert.equal(
    existsSync(sharedFile),
    true,
    'tenant blob referenced by surviving req body must survive',
  )
  assert.equal(store.readBlob(b.reqBodyArtifactId!, runB.run.id), shared)
  assert.equal(existsSync(aReqFile), false, 'deleted run request-body-only blob is reclaimed')
})

// --- Initial-insert wiring: broker `reqBody` projection -> recordWireExchange -> reqBodyArtifactId ---

const CALLER_SECRET = 'caller-named-secret-value-9d41c7'
const RUN_SECRET = 'run-scoped-secret-value-2e8b55'
let labOrigin = ''
const lab = createServer((req: IncomingMessage, res: ServerResponse) => {
  req.resume()
  req.on('end', () => {
    if (req.url === '/see-other') res.writeHead(303, { location: '/landing' }).end()
    else res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
})
before(async () => {
  await new Promise<void>(resolve => lab.listen(0, '127.0.0.1', resolve))
  labOrigin = `http://127.0.0.1:${(lab.address() as AddressInfo).port}`
})
after(async () => {
  lab.closeAllConnections()
  await new Promise<void>(resolve => lab.close(() => resolve()))
})

function labGrant(): Grant {
  return {
    origin: labOrigin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === labOrigin,
    audit: () => {},
  }
}

async function withLabBroker(fn: (broker: RequestBroker, grant: Grant) => Promise<void>) {
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    try {
      await fn(broker, labGrant())
    } finally {
      await broker.closeTransport()
    }
  })
}

const sendLab = (
  broker: RequestBroker,
  grant: Grant,
  method: 'GET' | 'DELETE' | 'POST' | 'PATCH' | 'PUT',
  pathAndQuery: string,
  body?: string,
) =>
  broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: labOrigin,
      method,
      pathAndQuery,
      headers: { 'Content-Type': 'application/json' },
      ...(body !== undefined ? { body } : {}),
      secrets: [{ value: CALLER_SECRET, placeholder: '[caller-secret]' }],
    },
    grant,
    AbortSignal.timeout(5_000),
  )

test('broker write exchanges persist a redacted request-body blob at insert; bodyless stay null', async t => {
  const { store } = makeTempStore(t)
  const ctx = approvedRun(store, newProj(store).id)
  const secrets = [{ value: RUN_SECRET, placeholder: '[run-secret]' }]
  const persist = (ex: Parameters<typeof recordWireExchange>[1]['exchange']) =>
    store.getExchange(
      ctx.run.id,
      recordWireExchange(store, {
        run: ctx.run,
        assignmentId: ctx.worker.id,
        exchange: ex,
        secrets,
      }).id,
    )!
  await withLabBroker(async (broker, grant) => {
    for (const method of ['POST', 'PATCH', 'PUT'] as const) {
      const body = JSON.stringify({ title: `via-${method}`, keep: 'visible-field' })
      const row = persist(await sendLab(broker, grant, method, '/items', body))
      assert.ok(row.reqBodyArtifactId, `${method} stores a request-body artifact`)
      assert.equal(store.readBlob(row.reqBodyArtifactId, ctx.run.id), body)
    }

    const redirectedBody = '{"action":"update","value":2}'
    const redirected = persist(await sendLab(broker, grant, 'POST', '/see-other', redirectedBody))
    assert.equal(redirected.status, 200, '303 followed to the landing page')
    assert.equal(store.readBlob(redirected.reqBodyArtifactId!, ctx.run.id), redirectedBody)

    for (const method of ['GET', 'DELETE'] as const) {
      const row = persist(await sendLab(broker, grant, method, '/items'))
      assert.equal(
        row.reqBodyArtifactId,
        null,
        `${method} without a body keeps reqBodyArtifactId null`,
      )
    }

    const leaky = JSON.stringify({ broker: CALLER_SECRET, run: RUN_SECRET, keep: 'visible-field' })
    const scrubbed = persist(await sendLab(broker, grant, 'POST', '/items', leaky))
    const stored = store.readBlob(scrubbed.reqBodyArtifactId!, ctx.run.id)
    assert.ok(
      !stored.includes(CALLER_SECRET),
      'broker-scrubbed caller secret never reaches the blob',
    )
    assert.ok(!stored.includes(RUN_SECRET), 'run secrets re-scrub the projection at write time')
    assert.ok(stored.includes('visible-field'))
  })
  // Synthesized / replayed exchanges without a projection stay bodyless.
  const synthesized = persist({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/x',
    status: 200,
    body: '{}',
    bodyTruncated: false,
  })
  assert.equal(synthesized.reqBodyArtifactId, null)
})

test('stored request-body blobs are GC-tracked: retained rows keep theirs, pruned rows reclaim theirs', async t => {
  const { dir, store } = makeTempStore(t)
  const ctx = approvedRun(store, newProj(store).id)
  const ids: string[] = []
  await withLabBroker(async (broker, grant) => {
    for (const n of [1, 2]) {
      const ex = await sendLab(
        broker,
        grant,
        'POST',
        '/items',
        JSON.stringify({ unique: `req-${n}` }),
      )
      ids.push(
        recordWireExchange(store, {
          run: ctx.run,
          assignmentId: ctx.worker.id,
          exchange: ex,
          secrets: [],
        }).id,
      )
    }
  })
  const [oldRow, keptRow] = ids.map(id => store.getExchange(ctx.run.id, id)!)
  const oldFile = artifactShardFile(dir, ctx.run.id, oldRow!.reqBodyArtifactId!, 'blobs')
  const keptFile = artifactShardFile(dir, ctx.run.id, keptRow!.reqBodyArtifactId!, 'blobs')
  assert.ok(existsSync(oldFile) && existsSync(keptFile))
  assert.ok(!readFileSync(keptFile).includes(CALLER_SECRET))
  store.pruneExchanges({ runId: ctx.run.id, keepLatest: 1 })
  assert.equal(existsSync(oldFile), false, 'pruned exchange request-body blob reclaimed')
  assert.equal(
    store.readBlob(keptRow!.reqBodyArtifactId!, ctx.run.id),
    JSON.stringify({ unique: 'req-2' }),
  )
})

test('live-seam browser onExchange persists visit write exchanges with their request-body artifact', async t => {
  const { store } = makeTempStore(t)
  const ctx = approvedRun(store, newProj(store).id)
  const formBody = JSON.stringify({ comment: 'from-the-rendered-page' })
  await withLabBroker(async (broker, grant) => {
    // The page of the visit, once it is open, writes and then reads by XHR: each rides the real broker.
    let visitExchangeIds: readonly string[] | undefined
    class NotedBrowser extends ScopedBrowser {
      override async visitPage(...visit: Parameters<ScopedBrowser['visitPage']>) {
        const result = await super.visitPage(...visit)
        visitExchangeIds = result.exchangeIds
        return result
      }
    }
    const browser = new NotedBrowser(broker, {
      launchBrowser: async () => chromiumAsking([['POST', formBody], ['GET']]),
    })
    t.after(() => browser.close())
    const recorded: string[] = []
    const runtime = bindLiveSeamBrowser(browser, grant, [labOrigin], exchange => {
      const id = recordWireExchange(store, {
        run: ctx.run,
        assignmentId: ctx.worker.id,
        exchange,
        secrets: [],
      }).id
      recorded.push(id)
      return id
    })
    await runtime!.visitPage('anon', `${labOrigin}/form`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      signal: undefined,
    })
    assert.deepEqual(visitExchangeIds, recorded, 'recorder ids land on the visit exchangeIds')
    const rows = recorded.map(id => store.getExchange(ctx.run.id, id)!)
    assert.equal(rows.length, 3, 'the document, the write and the read')
    const [, writeRow, readRow] = rows
    assert.equal(store.readBlob(writeRow!.reqBodyArtifactId!, ctx.run.id), formBody)
    assert.equal(readRow!.reqBodyArtifactId, null)
  })
})

/** A browser whose page, once its document is there, asks `/items` by XHR for each of `asks`: a method and a JSON body. */
function chromiumAsking(
  asks: readonly (readonly [method: string, body?: string])[],
): PlaywrightBrowserLike {
  let tap: Parameters<PlaywrightContext['route']>[1] = () => assert.fail('no route is installed')
  const ask = async (url: string, method: string, body: string | null, isDocument: boolean) => {
    const headers: Record<string, string> =
      body === null ? {} : { 'content-type': 'application/json' }
    await tap({
      request: () => ({
        ...{ url: () => url, method: () => method, headers: () => headers, postData: () => body },
        resourceType: () => (isDocument ? 'document' : 'xhr'),
        isNavigationRequest: () => isDocument,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async code => assert.fail(`${method} ${url} was refused: ${code}`),
      fulfill: async () => undefined,
    })
  }
  const seen = {
    ...{ domHtml: '', links: [], forms: [], cookieNames: [] },
    ...{ localStorageKeys: [], sessionStorageKeys: [] },
    postMessageListeners: {
      ...{ count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
      canaryHandledWithoutOriginCheck: false,
    },
  }
  const page: PlaywrightPage = {
    goto: async url => {
      await ask(url, 'GET', null, true)
      for (const [method, body = null] of asks) await ask(`${labOrigin}/items`, method, body, false)
      return { status: () => 200 }
    },
    ...{ on: () => undefined, url: () => `${labOrigin}/form`, title: async () => '' },
    evaluate: async (): Promise<any> => seen,
    ...{ waitForTimeout: async () => undefined, waitForLoadState: async () => undefined },
    setInputFiles: async () => assert.fail('no file is chosen'),
    close: async () => undefined,
  }
  const context: PlaywrightContext = {
    route: async (_url, handler) => void (tap = handler),
    ...{ addInitScript: async () => undefined, routeWebSocket: async () => undefined },
    ...{ newPage: async () => page, close: async () => undefined },
  }
  return {
    newContext: async () => context,
    ...{ isConnected: () => true, close: async () => undefined },
  }
}
