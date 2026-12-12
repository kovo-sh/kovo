import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { projectCodingSurface } from '../src/server/app/coding-surface-projector.ts'
import {
  detectOperationProtocol,
  normalizeRouteShape,
  wireTemplateIdentity,
  type OperationProtocol,
} from '../src/server/core/coverage/obligation-priority.ts'
import { hasStaticAssetExtension } from '../src/server/core/discovery/harvest-route-class.ts'
import type { RuntimeWireTemplate } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { observedSurfaceLines } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { coverageFrontierTemplates } from '../src/server/engine/runtime-coverage-binding.ts'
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

async function fixture(t: TestContext, handler: Parameters<typeof startHttpFixture>[1]) {
  const server = await startHttpFixture(t, handler)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-phase0-golden-'))
  const runtime = await createSeamScanRuntime({ target: server.origin, personas: PERSONAS })
  t.after(async () => {
    await runtime.dispose()
    rmSync(dir, { recursive: true, force: true })
  })

  async function project(staticAssets: readonly string[] = []) {
    // runCell projects every black-box cell with the minimal projector, then seeds coverage from it.
    runtime.seedCoverageFromProjection(
      await projectCodingSurface({
        outDir: dir,
        targetUrl: server.origin,
        allowedOrigins: [server.origin],
        personas: [{ name: 'owner', tenant: null, role: null, cookies: PERSONAS.owner.cookies }],
        repoDir: null,
        mode: 'minimal',
        capturedWireTemplates: runtime.vault.listTemplates(),
        readRoleDenials: () => runtime.surface.read()?.roleDenials ?? [],
      }),
    )
    const surface = runtime.surface.read()
    assert.ok(surface)
    const wire = runtime.vault.listTemplates()
    const frontier = runtime.coverage?.frontier()
    assert.ok(frontier)
    // The worker surface: raw observed lines (wire + projected templates), unranked and unfiltered.
    const observed = observedSurfaceLines(runtime)
    // The merged candidate surface (captured wire + projected templates + coverage frontier), keyed by wire identity.
    const candidates = new Map<string, RuntimeWireTemplate>(
      [
        ...wire,
        ...surface.templates,
        ...coverageFrontierTemplates(runtime.coverage, [...wire, ...surface.templates]),
      ].map(row => [wireTemplateIdentity(row), row] as const),
    )

    const frontierPaths = sortedUnique(
      [...frontier.pending, ...frontier.blocked].map(o => routeShape(o.pathTemplate)),
    )
    assert.ok(
      frontierPaths.every(path => !hasStaticAssetExtension(path)),
      'static assets in the coverage frontier',
    )
    for (const asset of staticAssets) {
      assert.ok(!frontierPaths.includes(asset), `${asset} is a coverage obligation`)
      // Raw, not filtered: a captured asset stays one wire line the worker may read past.
      assert.ok(
        observed.some(l => l.record.source === 'wire' && l.record.pathTemplate === asset),
        `${asset} missing from the raw observed surface`,
      )
    }
    assert.equal(
      observed.length,
      wire.length + surface.templates.length + surface.roleDenials.length,
    )

    const observedByKey = new Map<string, (typeof observed)[number]>(
      observed
        .filter(l => l.record.source !== 'role_denial')
        .map(l => [wireTemplateIdentity(l.record as unknown as RuntimeWireTemplate), l] as const),
    )

    function expectOperation(key: string, protocol: OperationProtocol) {
      const row = candidates.get(key)
      assert.ok(row, `the candidate surface is missing ${key}`)
      assert.equal(detectOperationProtocol(row.pathTemplate, row.opId), protocol, key)
      // Every captured / projected operation reaches workers as one raw observed line with its protocol.
      const line = observedByKey.get(key)
      assert.ok(line, `the observed surface is missing ${key}`)
      assert.equal(line.protocol, protocol, key)
    }

    return { surface, wire, candidates, expectOperation }
  }

  return { ...server, runtime, project }
}

// No suite wall-clock budget: every case is CPU-bound in-process work (fresh Store + seam +
// projection) with no latency claim, so a fixed deadline only measures host contention under the
// concurrent gate. Hangs stay bounded by the gate's per-file timeout; the one deliberately slow
// route is held open by an event, never a timer.
describe('Phase-0 app-shape golden harvest', { concurrency: true }, () => {
  test('classic SSR keeps captured protected navigation and leaves HTML forms to the navigator', async t => {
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
    for (const path of ['/account/profile', asset, `${asset}?v=2`]) {
      assert.equal(
        (await runtime.broker.send('owner', { method: 'GET', url: `${origin}${path}` })).status,
        200,
      )
    }
    const { wire, candidates, expectOperation } = await project([asset])
    assert.ok(requests.some(req => req.url === '/' && req.headers.cookie === `session=${SESSION}`))
    assert.equal(wire.filter(row => row.pathTemplate === asset).length, 1)
    assert.ok(
      requests.every(req => req.url !== '/account/preferences'),
      'the form is never submitted by recon',
    )
    expectOperation('GET /account/profile', 'rest')
    // No HTML scraping on the host: form actions are the LLM navigator's to find, not a passive frontier species.
    assert.equal(candidates.has('POST /account/preferences'), false)
  })

  test('single-endpoint GraphQL retains two operation keys', async t => {
    const fields = ['project', 'projects']
    const { origin, runtime, project } = await fixture(t, (req, body, res) => {
      if (req.url === '/') return html(res, '<a href="/graphql">GraphQL</a>')
      if (req.url === '/graphql' && req.method === 'POST') {
        const { query } = JSON.parse(body) as { query: string }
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

    const { surface, expectOperation } = await project()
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
    // The tarpit stays in flight until the harvest has run: event-ordered, not a timer load can outrun.
    const tarpitRelease = Promise.withResolvers<void>()
    t.after(() => tarpitRelease.resolve())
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
        await tarpitRelease.promise
        return html(res, '<p>Slow page</p>')
      }
      res.writeHead(404).end()
    })

    const get = (path: string) =>
      runtime.broker.send('owner', { method: 'GET', url: `${origin}${path}` })
    const [, harvested] = await Promise.all([
      get(tarpit).then(response => assert.equal(response.status, 200)),
      tarpitStarted.promise.then(async () => {
        try {
          const fetched = await Promise.all(['/', script, css, icon, records].map(get))
          assert.ok(fetched.every(response => response.status === 200))
          return await project([script, css, icon])
        } finally {
          tarpitRelease.resolve()
        }
      }),
    ])

    const { wire, expectOperation } = harvested
    for (const asset of [script, css, icon]) {
      assert.ok(
        wire.some(row => row.pathTemplate === asset),
        `${asset} reached the filter input`,
      )
    }
    expectOperation(`GET ${records}`, 'rest')
    assert.equal((await get(records)).status, 200)
  })
})
