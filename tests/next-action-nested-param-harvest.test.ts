import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  bindRouteParamCandidates,
  noteRouteParamBody,
  routeParamCandidatesFor,
} from '../src/server/discovery/next-route-param-bodies.ts'

const PARENT = '/orgs/org_alpha/items'
const SUMMARY = `${PARENT}/itm_secret_99/summary`
const COLLECTION = '/api/v1/management/items'
const ROUTE_CHUNK = '/_next/static/chunks/app/orgs/%5BorgId%5D/items/%5BitemId%5D/summary/page.js'
const SUMMARY_CHUNK = '/_next/static/chunks/item-summary.js'
const ACTION = '40abcdef1234567890abcdef1234567890abcdef12'
const SESSION = 'session=nested-fixture-owner'
const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  })
const html = (body: string) =>
  new Response(`<html>${body}</html>`, { headers: { 'content-type': 'text/html' } })

async function fixture(
  t: TestContext,
  options: {
    readonly next?: boolean
    readonly linked?: boolean
    readonly scopedCollection?: boolean
    readonly discovery?: 'seed' | 'route-ir'
  } = {},
) {
  const collection = options.scopedCollection ? '/api/v1/orgs/org_alpha/items' : COLLECTION
  const declaredCollection = options.scopedCollection ? '/api/v1/orgs/{orgId}/items' : COLLECTION
  const seen: { method: string; path: string; cookie: string; accept: string }[] = []
  const reply = (method: string, path: string, headers: Headers) => {
    const cookie = headers.get('cookie') ?? ''
    seen.push({ method, path, cookie, accept: headers.get('accept') ?? '' })
    if (path === '/openapi.json' && !options.discovery)
      return json({ openapi: '3.1.0', paths: { [declaredCollection]: { get: {} } } })
    if (path === collection) {
      if (cookie === SESSION) return json({ data: [{ id: 'itm_secret_99' }] })
      if (cookie === 'session=nested-fixture-peer') return json({ data: [{ id: 'itm_peer_98' }] })
      return json({ data: [{ id: 'itm_public_97' }] }, 401)
    }
    if (path === '/') {
      if (options.next === false) return html('Plain landing')
      return new Response(null, { status: 307, headers: { location: PARENT } })
    }
    if (path === PARENT) {
      const link = options.linked ? `<a href="${SUMMARY}">Summary</a>` : ''
      return html(`<script src="${ROUTE_CHUNK}"></script>${link}`)
    }
    if (path === SUMMARY && cookie === SESSION)
      return html(`<script src="${SUMMARY_CHUNK}"></script>`)
    if (path === ROUTE_CHUNK) return new Response('/* route entry */')
    if (path === SUMMARY_CHUNK) {
      return new Response(
        `createServerReference("${ACTION}",callServer,void 0,void 0,"resetItemAction");`,
        {
          headers: { 'content-type': 'application/javascript' },
        },
      )
    }
    return new Response(null, { status: 404 })
  }
  const server = createServer(async (req, res) => {
    const headers = new Headers()
    for (const [key, value] of Object.entries(req.headers)) {
      if (typeof value === 'string') headers.set(key, value)
    }
    const result = reply(
      req.method ?? 'GET',
      new URL(req.url ?? '/', 'http://127.0.0.1').pathname,
      headers,
    )
    res.writeHead(result.status, Object.fromEntries(result.headers)).end(await result.text())
  })
  const listening = await new Promise<boolean>((resolve, reject) => {
    server.once('error', (err: NodeJS.ErrnoException) =>
      err.code === 'EPERM' ? resolve(false) : reject(err),
    )
    server.listen(0, '127.0.0.1', () => resolve(true))
  })
  if (!listening) t.diagnostic('Loopback listen denied (EPERM), using the runtime fetch seam')
  const origin = `http://127.0.0.1:${listening ? (server.address() as AddressInfo).port : 1}`
  const fetchImpl: typeof fetch = listening
    ? fetch
    : async (input, init) =>
        reply(init?.method ?? 'GET', new URL(String(input)).pathname, new Headers(init?.headers))
  const dir = mkdtempSync(join(tmpdir(), 'kovo-next-nested-'))
  const repoDir = options.discovery === 'route-ir' ? join(dir, 'repo') : null
  if (repoDir) {
    const routeDir = join(repoDir, 'app', declaredCollection)
    mkdirSync(routeDir, { recursive: true })
    writeFileSync(
      join(routeDir, 'route.ts'),
      'export function GET() { return Response.json({ data: [] }) }\n',
    )
  }
  const runtime = createKovoScanRuntime({
    target: origin,
    repoDir,
    ...(options.discovery === 'seed'
      ? { seedTemplates: [{ method: 'GET', pathTemplate: declaredCollection }] }
      : {}),
    personas: {
      owner: { cookies: { session: 'nested-fixture-owner' } },
      peer: { cookies: { session: 'nested-fixture-peer' } },
    },
    fetchImpl,
  })
  t.after(async () => {
    runtime.dispose()
    if (listening) await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(dir, { recursive: true, force: true })
  })
  const project = async () => {
    await runtime.projectSurface({
      outDir: join(dir, 'surface'),
      mode: repoDir ? 'accelerated' : 'minimal',
      replay: false,
    })
    return runtime.surface.read()?.templates ?? []
  }
  return { collection, seen, runtime, project }
}

test('authenticated collection backfill unlocks a black-box nested App Router action', async t => {
  const { collection, project, seen } = await fixture(t)
  const templates = await project()
  assert.ok(
    templates.some(
      row => row.pathTemplate === SUMMARY && row.opId === `POST ${SUMMARY}#next-action:${ACTION}`,
    ),
  )
  assert.deepEqual(
    seen.filter(req => req.path === collection),
    [{ method: 'GET', path: collection, cookie: SESSION, accept: 'application/json' }],
  )
  assert.ok(seen.some(req => req.path === SUMMARY && req.cookie === SESSION))
  assert.ok(seen.some(req => req.path === SUMMARY_CHUNK && !req.cookie))
})

test('the landing parent ID materializes a parameterized GET collection', async t => {
  const { collection, project, seen } = await fixture(t, { scopedCollection: true })
  assert.ok((await project()).some(row => row.opId === `POST ${SUMMARY}#next-action:${ACTION}`))
  assert.deepEqual(
    seen.filter(req => req.path === collection).map(req => req.cookie),
    [SESSION],
  )
})

for (const discovery of ['seed', 'route-ir'] as const) {
  test(`a GET collection discovered through ${discovery} unlocks the nested page`, async t => {
    const { collection, project, seen } = await fixture(t, { discovery })
    assert.ok((await project()).some(row => row.opId === `POST ${SUMMARY}#next-action:${ACTION}`))
    assert.deepEqual(
      seen.filter(req => req.path === collection).map(req => req.cookie),
      [SESSION],
    )
  })
}

test('captured same-persona JSON supplies the ID without another GET', async t => {
  const { collection, project, runtime, seen } = await fixture(t)
  const prime = await runtime.broker.send('owner', { method: 'GET', url: collection })
  assert.equal(prime.status, 200)
  seen.length = 0
  assert.ok((await project()).some(row => row.opId === `POST ${SUMMARY}#next-action:${ACTION}`))
  assert.equal(seen.filter(req => req.path === collection).length, 0)
})

test('other personas and non-2xx responses do not seed the owner route', async t => {
  const { collection, project, runtime, seen } = await fixture(t)
  assert.equal((await runtime.broker.send('peer', { method: 'GET', url: collection })).status, 200)
  assert.equal(
    (await runtime.broker.send('anonymous', { method: 'GET', url: collection })).status,
    401,
  )
  seen.length = 0
  assert.ok((await project()).some(row => row.opId === `POST ${SUMMARY}#next-action:${ACTION}`))
  assert.deepEqual(
    seen.filter(req => req.path === collection).map(req => req.cookie),
    [SESSION],
  )
  assert.deepEqual(
    seen.filter(req => req.path.endsWith('/summary')).map(req => req.path),
    [SUMMARY],
  )
})

test('non-Next targets and already-materialized templates skip collection reads', async t => {
  await t.test('non-Next', async sub => {
    const { collection, project, seen } = await fixture(sub, { next: false })
    assert.equal(
      (await project()).some(row => row.opId?.includes('#next-action:')),
      false,
    )
    assert.equal(seen.filter(req => req.path === collection).length, 0)
  })
  await t.test('materialized from a page link', async sub => {
    const { collection, project, seen } = await fixture(sub, { linked: true })
    assert.ok((await project()).some(row => row.opId === `POST ${SUMMARY}#next-action:${ACTION}`))
    assert.equal(seen.filter(req => req.path === collection).length, 0)
  })
})

test('JSON root and envelope records bind all primary IDs to the resource parameter', () => {
  const scope = {}
  noteRouteParamBody(
    scope,
    '{"id":"survey_alpha","projectId":"proj_42"}',
    '/api/v1/management/surveys',
  )
  noteRouteParamBody(scope, '{"data":[{"id":42},{"id":"survey_beta"}]}', '/api/v2/surveys')
  noteRouteParamBody(scope, '[{"id":"org_alpha"}]', '/api/v1/organizations')
  noteRouteParamBody(scope, '{"data":{"id":"draft"}}', '/api/v1/categories')
  const ids = bindRouteParamCandidates(routeParamCandidatesFor(scope).candidates, [
    '/projects/:projectId/surveys/:surveyId/summary',
    '/organizations/:organizationId',
    '/classes/:categoryId',
  ])
  assert.deepEqual(
    ids.map(id => [id.fieldName, id.resourceId]),
    [
      ['projectId', 'proj_42'],
      ['surveyId', 'survey_alpha'],
      ['surveyId', '42'],
      ['surveyId', 'survey_beta'],
      ['organizationId', 'org_alpha'],
      ['categoryId', 'draft'],
    ],
  )
})
