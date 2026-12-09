/**
 * Multi-layer `/surface/` projection (C39-W0-C) through the runtime surface binding:
 *   Layer 1 route-guard IR + route-bound sink hypotheses, Layer 2 framework-independent source-module frontier
 *   (white-box, accelerated), and Layer 3 the always-on live black-box harvest dialed through the broker port as the
 *   anonymous persona, plus credentialed App Router page checks (white-box AND `repoDir: null`).
 *
 *   1. a supported-framework repo emits route IR + sink hypotheses + source modules + black-box artifacts;
 *   2. a custom-router repo with zero IR routes still yields a non-empty source-module frontier + live frontier;
 *   3. a black-box scan (`repoDir: null`) projects only the live harvest, scope-jailed to the target origin.
 *
 * Hermetic (in-memory broker port, temp repos), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createRuntimeSurfaceBinding } from '../src/server/app/kovo-scan-runtime-surface.ts'

const ORIGIN = 'http://127.0.0.1:7311'
const PERSONA_COOKIE = 'c39-surface-member-cookie-value'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

function writeRepo(files: Readonly<Record<string, string>>): string {
  const root = tmp('kovo-c39-ir-repo-')
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const OPENAPI = JSON.stringify({
  openapi: '3.0.0',
  paths: { '/api/items/{id}': { get: { operationId: 'getItem' } } },
})
const PAGE = `<html><script src="/static/app.js"></script><script src="https://cdn.other.test/x.js"></script></html>`
const BUNDLE = `const routes = [{ path: '/dashboard' }]; fetch('/api/items/1'); router.get('/api/reports', h)`

/** In-memory target behind the broker port; records every (persona, method, path) the binding sends. */
function fakeTarget(): {
  sent: { persona: string; method: string; url: string }[]
  send: (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>
} {
  const sent: { persona: string; method: string; url: string }[] = []
  const send = async (persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    if (url.origin !== ORIGIN) throw new Error('broker refused off-scope origin')
    sent.push({ persona, method: req.method, url: req.url })
    const ok = (body: string, type: string): RuntimeHttpResponse => ({
      status: 200,
      headers: { 'content-type': type },
      body,
    })
    if (req.method === 'GET' && url.pathname === '/') return ok(PAGE, 'text/html')
    if (req.method === 'GET' && url.pathname === '/static/app.js')
      return ok(BUNDLE, 'application/javascript')
    if (req.method === 'GET' && url.pathname === '/openapi.json')
      return ok(OPENAPI, 'application/json')
    return { status: 404, headers: {}, body: '' }
  }
  return { sent, send }
}

function bind(repoDir: string | null) {
  const target = fakeTarget()
  const counters: Record<string, number> = {}
  const binding = createRuntimeSurfaceBinding({
    origin: ORIGIN,
    targetUrl: `${ORIGIN}/app`,
    repoDir,
    personas: [{ name: 'beta', tenant: 't1', role: 'viewer', cookies: { sid: PERSONA_COOKIE } }],
    sendNoRedirect: target.send,
    listTemplates: () => [],
    rolePairs: () => [],
    bump: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
  })
  return { binding, counters, sent: target.sent }
}

const readDoc = (dir: string, name: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(dir, name), 'utf8')) as Record<string, unknown>

/** Layer 3 invariants shared by every scan shape. */
function assertLiveHarvest(
  dir: string,
  res: Awaited<ReturnType<ReturnType<typeof bind>['binding']['project']>>,
  counters: Readonly<Record<string, number>>,
  sent: readonly { persona: string; method: string; url: string }[],
): void {
  assert.ok(res.liveHarvest.artifacts.includes('openapi.json'))
  assert.ok(res.liveHarvest.artifacts.includes('js-routes.json'))
  assert.ok(res.liveHarvest.artifacts.some(a => a.startsWith('js-bundles/')))
  assert.equal(res.liveHarvest.openapiOperations, 1)
  assert.ok(res.liveHarvest.jsRoutes > 0)
  assert.equal(counters['surface.blackbox.artifacts_written'], res.liveHarvest.artifacts.length)
  assert.equal(
    counters['surface.blackbox.harvest_exchanges'],
    sent.filter(s => s.persona === 'anonymous').length,
  )
  assert.equal(
    counters['surface.next_actions.harvest_exchanges'],
    sent.filter(s => s.persona === 'beta').length,
  )
  assert.ok((counters['blackbox.harvest.bundles_out_of_scope'] ?? 0) >= 1, 'off-scope CDN refused')
  const jsRoutes = readDoc(dir, 'js-routes.json') as { routes: string[]; callPaths: string[] }
  assert.ok(jsRoutes.routes.includes('/api/reports'))
  assert.ok(jsRoutes.callPaths.includes('/api/items/1'))
  assert.ok(sent.length > 0)
  assert.ok(sent.every(s => s.persona === 'anonymous' || s.persona === 'beta'))
  assert.deepEqual(
    sent.filter(s => s.persona === 'beta').map(s => new URL(s.url).pathname),
    ['/app'],
  )
  assert.ok(sent.every(s => new URL(s.url).origin === ORIGIN))
  const bytes = res.filesWritten
    .concat(res.liveHarvest.artifacts)
    .map(n => readFileSync(join(dir, n), 'utf8'))
    .join('\n')
  assert.ok(!bytes.includes(PERSONA_COOKIE), 'persona credentials never reach /surface/')
}

describe('projectCodingSurface multi-layer discovery (route IR, source modules, live harvest)', () => {
  it('supported-framework repo emits route IR + sink hypotheses + source modules + black-box artifacts', async () => {
    const repo = writeRepo({
      'src/server/files.ts': [
        "import express from 'express'",
        "import path from 'node:path'",
        "import { readFile } from 'node:fs/promises'",
        'const ROOT = "/srv/files"',
        'export const app = express()',
        "app.get('/files/:name', async (req, res) => {",
        '  const p = path.join(ROOT, req.params.name)',
        '  const data = await readFile(p)',
        '  res.send(data)',
        '})',
        '',
      ].join('\n'),
    })
    const outDir = join(tmp('kovo-c39-ir-out-'), 'surface')
    const { binding, counters, sent } = bind(repo)
    const res = await binding.project({ outDir, mode: 'accelerated', replay: false })

    assert.ok(res.routeIr, 'accelerated white-box runs Layer 1')
    assert.ok(res.routeIr.records >= 1)
    assert.equal(res.routeIr.routeFiles, 1)
    assert.ok(res.routeIr.sinkHypotheses >= 1)
    assert.ok(res.sourceModules && res.sourceModules.modules >= 1)
    assert.equal(res.sourceModules.languages['.ts'], 1)
    for (const f of ['route-ir.json', 'sink-hypotheses.json', 'source-modules.json'])
      assert.ok(res.filesWritten.includes(f), f)

    const ir = readDoc(outDir, 'route-ir.json') as {
      records: { method: string; pathTemplate: string; sourceFile: string }[]
    }
    assert.ok(
      ir.records.some(r => r.method === 'GET' && r.sourceFile === 'src/server/files.ts'),
      JSON.stringify(ir.records),
    )
    const sinks = readDoc(outDir, 'sink-hypotheses.json') as {
      hypotheses: Record<string, unknown>[]
    }
    assert.ok(sinks.hypotheses.some(h => h.file === 'src/server/files.ts'))
    assert.ok(
      sinks.hypotheses.every(h => !('codeSlice' in h) && !('summary' in h)),
      'locations only, never source text',
    )
    const mods = readDoc(outDir, 'source-modules.json') as {
      modules: { rel: string; routeRegistrations: number }[]
    }
    assert.equal(mods.modules[0]?.rel, 'src/server/files.ts')
    assert.ok(mods.modules[0]!.routeRegistrations >= 1)

    assert.equal(counters['surface.route_ir.records'], res.routeIr.records)
    assert.equal(counters['surface.route_ir.route_files'], 1)
    assert.equal(counters['surface.sink_hypotheses'], res.routeIr.sinkHypotheses)
    assert.equal(counters['surface.source_modules'], res.sourceModules.modules)
    assert.equal(counters['surface.source_modules.ext.ts'], 1)
    assertLiveHarvest(outDir, res, counters, sent)
  })

  it('custom-router repo with zero IR routes still yields source modules + the live black-box frontier', async () => {
    const repo = writeRepo({
      'Cargo.toml': '[package]\nname = "svc"\nversion = "0.1.0"\n',
      'src/main.rs': [
        'fn dispatch(method: &str, target: &str) -> u16 {',
        '    match (method, target) {',
        '        ("GET", "/health") => health(),',
        '        ("POST", "/jobs") => enqueue(),',
        '        _ => 404,',
        '    }',
        '}',
        '',
      ].join('\n'),
      'src/jobs.rs': 'pub fn enqueue() -> u16 { 202 }\n',
    })
    const outDir = join(tmp('kovo-c39-rs-out-'), 'surface')
    const { binding, counters, sent } = bind(repo)
    const res = await binding.project({ outDir, mode: 'accelerated', replay: false })

    assert.equal(
      res.routeIr?.records,
      0,
      'no framework extractor recognizes a hand-rolled match router',
    )
    assert.equal(res.routeIr?.sinkHypotheses, 0)
    assert.ok(
      res.sourceModules && res.sourceModules.modules > 0,
      'white-box denominator is never empty',
    )
    assert.equal(res.sourceModules.languages['.rs'], 2)
    assert.equal(counters['surface.route_ir.records'] ?? 0, 0)
    assert.equal(counters['surface.source_modules'], 2)
    assert.equal(counters['surface.source_modules.ext.rs'], 2)
    const mods = readDoc(outDir, 'source-modules.json') as { modules: { rel: string }[] }
    assert.deepEqual(mods.modules.map(m => m.rel).sort(), ['src/jobs.rs', 'src/main.rs'])
    assertLiveHarvest(outDir, res, counters, sent)
  })

  it('black-box scan (repoDir: null) projects the live harvest only, scope-jailed and secret-free', async () => {
    const outDir = join(tmp('kovo-c39-bb-out-'), 'surface')
    const { binding, counters, sent } = bind(null)
    const res = await binding.project({ outDir, mode: 'minimal', replay: true })

    assert.equal(res.blackbox, true)
    assert.equal(res.routeIr, null)
    assert.equal(res.sourceModules, null)
    assert.equal(counters['surface.route_ir.records'], undefined)
    assert.equal(counters['surface.source_modules'], undefined)
    assert.deepEqual(res.filesWritten.sort(), [
      'personas.json',
      'role-denials.json',
      'target.json',
      'wire-templates.json',
    ])
    const openapi = readDoc(outDir, 'openapi.json') as {
      operations: { method: string; path: string }[]
    }
    assert.deepEqual(
      openapi.operations.map(o => `${o.method} ${o.path}`),
      ['GET /api/items/{id}'],
    )
    assert.ok(binding.read(), 'read-back still parses next to the harvested artifacts')
    assertLiveHarvest(outDir, res, counters, sent)
  })
})
