import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  detectOperationProtocol,
  normalizeRouteShape,
  wireTemplateIdentity,
  type OperationProtocol,
} from '../src/server/core/coverage/obligation-priority.ts'
import { hasStaticAssetExtension } from '../src/server/core/discovery/harvest-route-class.ts'
import type { RuntimeWireTemplate } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { buildAdvisorySurfaceMap } from '../src/server/engine/coding-swarm/advisory-surface-map.ts'
import { coverageFrontierTemplates } from '../src/server/engine/runtime-coverage-binding.ts'
import { seedSurface } from '../src/server/experiments/coding-swarm-accelerated/surface-seeder.ts'
import { prioritizeSurface } from '../src/server/experiments/coding-swarm-high-coord/surface-priority.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { startHttpFixture } from './v4-tier-helpers.ts'

const SESSION = 'phase0-fixture-owner'
const PERSONAS = { owner: { cookies: { session: SESSION } } }

function html(res: ServerResponse, body: string) {
  res.writeHead(200, { 'content-type': 'text/html' }).end(`<!doctype html><html>${body}</html>`)
}

function json(res: ServerResponse, body: unknown) {
  res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body))
}

const sortedUnique = (values: readonly string[]) => [...new Set(values)].sort()
const routeShape = (path: string) => normalizeRouteShape(normalizeRouteTemplate(path))

// Accelerated templates normalize page IDs and may carry a separate tRPC procedure ID.
// The canonical tRPC wire key already encodes the procedures in its path.
function operationKey(row: RuntimeWireTemplate): string {
  const pathTemplate = routeShape(row.pathTemplate)
  return detectOperationProtocol(row.pathTemplate, row.opId) === 'trpc'
    ? wireTemplateIdentity({ method: row.method, pathTemplate })
    : wireTemplateIdentity({ ...row, pathTemplate, opId: wireTemplateIdentity(row) })
}

async function fixture(t: TestContext, handler: Parameters<typeof startHttpFixture>[1]) {
  const server = await startHttpFixture(t, handler)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-phase0-golden-'))
  const runtime = createKovoScanRuntime({ target: server.origin, personas: PERSONAS })
  t.after(() => {
    runtime.dispose()
    rmSync(dir, { recursive: true, force: true })
  })

  async function project(staticAssets: readonly string[] = []) {
    // arena-race uses the minimal projector for every black-box cell, regardless of engine.
    const projection = await runtime.projectSurface({ outDir: dir, mode: 'minimal', replay: true })
    const surface = runtime.surface.read()
    assert.ok(surface)
    const wire = runtime.vault.listTemplates()
    const frontier = runtime.coverage?.frontier()
    assert.ok(frontier)
    const minimal = buildAdvisorySurfaceMap({
      frontier,
      wireTemplates: wire,
      surfaceTemplates: surface.templates,
    })
    const candidates = new Map(
      [
        ...wire,
        ...surface.templates,
        ...coverageFrontierTemplates(runtime.coverage, [...wire, ...surface.templates]),
      ].map(row => [wireTemplateIdentity(row), row] as const),
    )
    const highCoord = prioritizeSurface([...candidates.values()])
    const accelerated = seedSurface(runtime).packets.flatMap(packet => packet.ops)

    const minimalPaths = sortedUnique(
      minimal.families.flatMap(family => family.samplePaths.map(routeShape)),
    )
    const highCoordPaths = sortedUnique(highCoord.map(row => routeShape(row.pathTemplate)))
    const acceleratedPaths = sortedUnique(accelerated.map(row => routeShape(row.pathTemplate)))
    assert.deepEqual(highCoordPaths, minimalPaths, 'high-coord and minimal route membership')
    assert.deepEqual(acceleratedPaths, minimalPaths, 'accelerated and minimal route membership')
    assert.ok(
      minimalPaths.every(path => !hasStaticAssetExtension(path)),
      'static assets in the prioritized surface',
    )
    for (const asset of staticAssets)
      assert.ok(!minimalPaths.includes(asset), `${asset} is targetable`)
    assert.deepEqual(
      sortedUnique(accelerated.map(operationKey)),
      sortedUnique(highCoord.map(operationKey)),
      'prioritized operation keys',
    )

    const minimalKeys = new Set(minimal.families.flatMap(family => family.opIds))

    function expectOperation(key: string, protocol: OperationProtocol, frontierOnly = false) {
      const high = highCoord.find(row => wireTemplateIdentity(row) === key)
      assert.ok(high, `high-coord is missing ${key}`)
      const fast = accelerated.find(row => operationKey(row) === operationKey(high))
      assert.ok(fast, `accelerated is missing ${key}`)
      assert.equal(detectOperationProtocol(high.pathTemplate, high.opId), protocol, key)
      assert.equal(fast.protocol, protocol === 'next-action' ? 'next_action' : protocol, key)
      if (protocol === 'next-action') assert.equal(fast.opId, key)
      // Minimal renders passive frontier entries by route and method. Captured wire operations also retain their IDs.
      if (frontierOnly) {
        const method = key.split(' ', 1)[0]!
        assert.ok(
          minimal.families.some(
            family =>
              family.samplePaths.includes(normalizeRouteShape(high.pathTemplate)) &&
              family.methods.includes(method),
          ),
          `minimal is missing ${key}`,
        )
      } else {
        assert.ok(minimalKeys.has(key), `minimal is missing ${key}`)
      }
    }

    return { projection, surface, wire, expectOperation }
  }

  return { ...server, runtime, project }
}

describe('Phase-0 app-shape golden harvest', { concurrency: true, timeout: 3_000 }, () => {
  test('classic SSR discovers protected navigation and CSRF forms', async t => {
    const asset = '/assets/account.css'
    const { origin, runtime, project, requests } = await fixture(t, (req, _body, res) => {
      if (req.url === '/') {
        if (req.headers.cookie !== `session=${SESSION}`) return html(res, '<p>Sign in</p>')
        return html(
          res,
          `<meta name="csrf-token" content="fixture-csrf">
          <a href="/account/profile">Profile</a><a href="${asset}">Styles</a>
          <link rel="stylesheet" href="${asset}"><a href="${asset}?v=2">Styles again</a>
          <form method="post" action="/account/preferences">
            <input type="hidden" name="authenticity_token" value="fixture-csrf">
            <input name="timezone">
          </form>`,
        )
      }
      if (req.url === '/account/profile' && req.headers.cookie === `session=${SESSION}`) {
        return html(res, '<p>My profile</p>')
      }
      if (req.url === asset || req.url === `${asset}?v=2`) {
        return res.writeHead(200, { 'content-type': 'text/css' }).end('body { color: navy; }')
      }
      res.writeHead(404).end()
    })

    assert.equal((await runtime.broker.send('owner', { method: 'GET', url: origin })).status, 200)
    for (const path of [asset, `${asset}?v=2`]) {
      assert.equal(
        (await runtime.broker.send('owner', { method: 'GET', url: `${origin}${path}` })).status,
        200,
      )
    }
    const { wire, expectOperation } = await project([asset])
    assert.ok(requests.some(req => req.url === '/' && req.headers.cookie === `session=${SESSION}`))
    assert.ok(requests.some(req => req.url === '/' && req.headers.cookie === undefined))
    assert.equal(wire.filter(row => row.pathTemplate === asset).length, 1)
    assert.ok(
      requests.every(req => req.url !== '/account/preferences'),
      'the form was discovered passively',
    )
    expectOperation('GET /account/profile', 'rest', true)
    expectOperation('POST /account/preferences', 'rest', true)
  })

  test('App Router binds a nested authenticated page from an API collection and harvests its action', async t => {
    const parent = '/orgs/org_1/items'
    const collection = '/api/v1/items'
    const settings = `${parent}/itm_42/settings`
    const routeChunk =
      '/_next/static/chunks/app/orgs/%5BorgId%5D/items/%5BitemId%5D/settings/page.js'
    const settingsChunk = '/_next/static/chunks/settings.js'
    const action = '40abcdef1234567890abcdef1234567890abcdef12'
    const { project, requests } = await fixture(t, (req, _body, res) => {
      const owner = req.headers.cookie === `session=${SESSION}`
      if (req.url === '/') return res.writeHead(307, { location: parent }).end()
      if (req.url === parent) return html(res, `<script src="${routeChunk}"></script>`)
      if (req.url === '/openapi.json') {
        return json(res, { openapi: '3.1.0', paths: { [collection]: { get: {} } } })
      }
      if (req.url === collection && owner) return json(res, { data: [{ id: 'itm_42' }] })
      if (req.url === settings && owner)
        return html(res, `<script src="${settingsChunk}"></script>`)
      if (req.url === routeChunk)
        return res.writeHead(200, { 'content-type': 'application/javascript' }).end()
      if (req.url === settingsChunk) {
        return res
          .writeHead(200, { 'content-type': 'application/javascript' })
          .end(`createServerReference("${action}",callServer,void 0,void 0,"saveSettings");`)
      }
      res.writeHead(404).end()
    })

    const { surface, expectOperation } = await project([routeChunk, settingsChunk])
    const key = `POST ${settings}#next-action:${action}`
    assert.deepEqual(
      requests.filter(req => req.url === collection).map(req => req.headers.cookie),
      [`session=${SESSION}`],
    )
    assert.ok(
      requests.some(req => req.url === settings && req.headers.cookie === `session=${SESSION}`),
    )
    assert.ok(requests.some(req => req.url === settingsChunk && req.headers.cookie === undefined))
    assert.deepEqual(
      surface.templates.filter(row => row.pathTemplate === settings).map(row => row.opId),
      [key],
    )
    assert.ok(surface.templates.every(row => row.pathTemplate !== settingsChunk))
    expectOperation(key, 'next-action')
  })

  test('single-endpoint GraphQL retains two operation keys alongside the harvested schema', async t => {
    const fields = ['project', 'projects']
    const introspection = {
      data: {
        __schema: {
          queryType: { name: 'Query' },
          mutationType: null,
          types: [
            {
              name: 'Query',
              kind: 'OBJECT',
              fields: fields.map(name => ({
                name,
                args: [],
                type: { kind: 'SCALAR', name: 'String' },
              })),
            },
          ],
        },
      },
    }
    const { origin, runtime, project, requests } = await fixture(t, (req, body, res) => {
      if (req.url === '/') return html(res, '<a href="/graphql">GraphQL</a>')
      if (req.url === '/graphql' && req.method === 'POST') {
        const { query } = JSON.parse(body) as { query: string }
        if (query.includes('__schema')) return json(res, introspection)
        const field = fields.find(name => query === `{ ${name} }`)
        if (field !== undefined) return json(res, { data: { [field]: 'fixture project' } })
      }
      res.writeHead(404).end()
    })

    // Model observed client operations at the real broker wire boundary, as in a captured SPA session.
    for (const field of fields) {
      const response = await runtime.broker.send('owner', {
        method: 'POST',
        url: `${origin}/graphql`,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query: `{ ${field} }` }),
      })
      assert.equal(response.status, 200)
    }

    const { projection, surface, expectOperation } = await project()
    assert.ok(
      requests.some(
        req => req.method === 'POST' && req.url === '/graphql' && req.body.includes('__schema'),
      ),
    )
    const schema = JSON.parse(
      readFileSync(join(projection.dir, 'graphql-schema.json'), 'utf8'),
    ) as {
      endpoint: string
      operations: string[]
    }
    assert.equal(schema.endpoint, '/graphql')
    assert.deepEqual(
      schema.operations,
      fields.map(field => `Query.${field}`),
    )
    const keys = fields.map(field => `POST /graphql#gql:query:${field}`)
    assert.deepEqual(
      surface.templates
        .filter(row => row.pathTemplate === '/graphql')
        .map(row => row.opId)
        .sort(),
      keys,
    )
    for (const key of keys) expectOperation(key, 'graphql')
  })

  test('tRPC preserves batch slots and distinct procedure keys', async t => {
    const base = '/api/trpc/'
    const procedures = ['project.get', 'project.update']
    const batchPath = `${base}${procedures.join(',')}?batch=1`
    const { origin, runtime, project, requests } = await fixture(t, (req, _body, res) => {
      const result = (procedure: string) => ({ result: { data: { procedure } } })
      if (req.url === '/') return html(res, '<main>Projects</main>')
      if (req.url === batchPath && req.method === 'POST') return json(res, procedures.map(result))
      if (req.url === `${base}project.get` && req.method === 'GET')
        return json(res, result('project.get'))
      if (req.url === `${base}project.update` && req.method === 'POST')
        return json(res, result('project.update'))
      res.writeHead(404).end()
    })

    for (const [method, path] of [
      ['POST', batchPath],
      ['GET', `${base}project.get`],
      ['POST', `${base}project.update`],
    ] as const) {
      assert.equal(
        (await runtime.broker.send('owner', { method, url: `${origin}${path}` })).status,
        200,
      )
    }

    const batch = requests.find(req => req.url === batchPath)
    assert.ok(batch)
    const decoded = decodeProtocolRequest({ origin, method: batch.method, path: batch.url })
    assert.equal(decoded.transport, 'trpc')
    assert.equal(decoded.isBatch, true)
    assert.deepEqual(
      decoded.subOperations,
      procedures.map(procedure => `trpc:${procedure}`),
    )

    const { expectOperation } = await project()
    expectOperation(`POST ${base}${procedures.join(',')}`, 'trpc')
    expectOperation(`GET ${base}project.get`, 'trpc')
    expectOperation(`POST ${base}project.update`, 'trpc')
  })

  test('hybrid SPA keeps its JSON API reachable while a slow route and asset traps are present', async t => {
    const script = '/assets/app.js'
    const css = '/_next/static/css/main.css'
    const icon = '/favicon.ico'
    const records = '/api/v2/records'
    const tarpit = '/slow'
    const tarpitStarted = Promise.withResolvers<void>()
    const { origin, runtime, project } = await fixture(t, async (req, _body, res) => {
      if (req.url === '/') {
        return html(
          res,
          `<script src="${script}"></script><link rel="stylesheet" href="${css}">
          <link rel="icon" href="${icon}"><a href="${records}">Records</a><a href="${tarpit}">Slow</a>`,
        )
      }
      if (req.url === script) {
        return res
          .writeHead(200, { 'content-type': 'application/javascript' })
          .end(`fetch("${records}")`)
      }
      if (req.url === css)
        return res.writeHead(200, { 'content-type': 'text/css' }).end('body { margin: 0; }')
      if (req.url === icon)
        return res.writeHead(200, { 'content-type': 'image/x-icon' }).end('fixture icon')
      if (req.url === records) return json(res, { data: [{ id: 'rec_1' }] })
      if (req.url === tarpit) {
        tarpitStarted.resolve()
        await delay(300)
        return html(res, '<p>Slow page</p>')
      }
      res.writeHead(404).end()
    })

    const get = (path: string) =>
      runtime.broker.send('owner', { method: 'GET', url: `${origin}${path}` })
    const [, harvested] = await Promise.all([
      get(tarpit).then(response => assert.equal(response.status, 200)),
      tarpitStarted.promise.then(async () => {
        const fetched = await Promise.all(['/', script, css, icon].map(get))
        assert.ok(fetched.every(response => response.status === 200))
        return project([script, css, icon])
      }),
    ])

    const { projection, wire, expectOperation } = harvested
    const js = JSON.parse(readFileSync(join(projection.dir, 'js-routes.json'), 'utf8')) as {
      callPaths: string[]
    }
    assert.deepEqual(js.callPaths, [records])
    for (const asset of [script, css, icon]) {
      assert.ok(
        wire.some(row => row.pathTemplate === asset),
        `${asset} reached the filter input`,
      )
    }
    expectOperation(`GET ${records}`, 'rest', true)
    assert.equal((await get(records)).status, 200)
  })
})
