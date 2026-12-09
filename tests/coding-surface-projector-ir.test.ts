/**
 * Multi-layer `/surface/` projection (C39-W0-C) through the runtime surface binding:
 *   Layer 1 declared-spec route IR + route-bound sink hypotheses and Layer 2 framework-independent source-module frontier
 *   (white-box, accelerated), plus the single anonymous landing exchange dialed through the broker port on every
 *   projection (white-box AND `repoDir: null`).
 *
 *   1. a repo declaring an OpenAPI document emits route IR (+ the sink-hypotheses document) + source modules;
 *   2. a custom-router repo with no declared spec (zero IR routes) still yields a non-empty source-module frontier;
 *   3. a black-box scan (`repoDir: null`) projects only the base documents after one anonymous landing exchange;
 *   4. a landing transport error is counted and projection continues.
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

const TARGET_URL = `${ORIGIN}/app`
const PAGE = `<html><script src="/static/app.js"></script></html>`

/** In-memory target behind the broker port; records every (persona, method, path) the binding sends. */
function fakeTarget(down: boolean): {
  sent: { persona: string; method: string; url: string }[]
  send: (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>
} {
  const sent: { persona: string; method: string; url: string }[] = []
  const send = async (persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    if (url.origin !== ORIGIN) throw new Error('broker refused off-scope origin')
    sent.push({ persona, method: req.method, url: req.url })
    if (down) throw new Error('transport down')
    if (req.method === 'GET' && url.pathname === '/app')
      return { status: 200, headers: { 'content-type': 'text/html' }, body: PAGE }
    return { status: 404, headers: {}, body: '' }
  }
  return { sent, send }
}

function bind(repoDir: string | null, down = false) {
  const target = fakeTarget(down)
  const counters: Record<string, number> = {}
  const binding = createRuntimeSurfaceBinding({
    origin: ORIGIN,
    targetUrl: TARGET_URL,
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

/** Landing-exchange invariants shared by every scan shape. */
function assertLandingOnly(
  dir: string,
  res: Awaited<ReturnType<ReturnType<typeof bind>['binding']['project']>>,
  counters: Readonly<Record<string, number>>,
  sent: readonly { persona: string; method: string; url: string }[],
): void {
  assert.deepEqual(
    sent,
    [{ persona: 'anonymous', method: 'GET', url: TARGET_URL }],
    'one anonymous landing GET',
  )
  assert.equal(counters['surface.landing_exchanges'], 1)
  assert.equal(counters['surface.landing.transport_error'], undefined)
  // No Next.js wire signal on this origin => the authenticated App Router lane never dials.
  assert.equal(counters['surface.next_actions.lane_started'], undefined)
  for (const gone of ['openapi.json', 'js-routes.json', 'graphql-schema.json'])
    assert.ok(!res.filesWritten.includes(gone), gone)
  const bytes = res.filesWritten.map(n => readFileSync(join(dir, n), 'utf8')).join('\n')
  assert.ok(!bytes.includes(PERSONA_COOKIE), 'persona credentials never reach /surface/')
}

describe('projectCodingSurface multi-layer discovery (route IR, source modules, landing exchange)', () => {
  it('declared-spec repo emits route IR + sink-hypotheses document + source modules', async () => {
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
      'openapi.json': JSON.stringify({
        openapi: '3.0.0',
        paths: { '/files/{name}': { get: { responses: {} } } },
      }),
    })
    const outDir = join(tmp('kovo-c39-ir-out-'), 'surface')
    const { binding, counters, sent } = bind(repo)
    const res = await binding.project({ outDir, mode: 'accelerated' })

    assert.ok(res.routeIr, 'accelerated white-box runs Layer 1')
    assert.ok(res.routeIr.records >= 1)
    assert.equal(res.routeIr.routeFiles, 1)
    assert.ok(res.sourceModules && res.sourceModules.modules >= 1)
    assert.equal(res.sourceModules.languages['.ts'], 1)
    for (const f of ['route-ir.json', 'sink-hypotheses.json', 'source-modules.json'])
      assert.ok(res.filesWritten.includes(f), f)

    const ir = readDoc(outDir, 'route-ir.json') as {
      records: { method: string; pathTemplate: string; sourceFile: string }[]
    }
    assert.ok(
      ir.records.some(
        r =>
          r.method === 'GET' &&
          r.pathTemplate === '/files/:name' &&
          r.sourceFile === 'openapi.json',
      ),
      JSON.stringify(ir.records),
    )
    const sinks = readDoc(outDir, 'sink-hypotheses.json') as {
      hypotheses: Record<string, unknown>[]
    }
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
    assertLandingOnly(outDir, res, counters, sent)
  })

  it('custom-router repo with zero IR routes still yields source modules', async () => {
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
    const res = await binding.project({ outDir, mode: 'accelerated' })

    assert.equal(res.routeIr?.records, 0, 'no declared OpenAPI document => zero route IR records')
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
    assertLandingOnly(outDir, res, counters, sent)
  })

  it('black-box scan (repoDir: null) projects the base documents after one anonymous landing exchange', async () => {
    const outDir = join(tmp('kovo-c39-bb-out-'), 'surface')
    const { binding, counters, sent } = bind(null)
    const res = await binding.project({ outDir, mode: 'minimal' })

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
    assert.ok(binding.read(), 'read-back parses the projection')
    assertLandingOnly(outDir, res, counters, sent)
  })

  it('a landing transport error is counted and projection continues', async () => {
    const outDir = join(tmp('kovo-c39-down-out-'), 'surface')
    const { binding, counters, sent } = bind(null, true)
    const res = await binding.project({ outDir, mode: 'minimal' })

    assert.equal(sent.length, 1, 'the landing GET is attempted once, never retried')
    assert.equal(counters['surface.landing.transport_error'], 1)
    assert.equal(counters['surface.landing_exchanges'], undefined)
    assert.equal(counters['surface.projected'], 1)
    assert.ok(res.filesWritten.includes('wire-templates.json'))
    assert.ok(binding.read(), 'projection still read back after a transient landing failure')
  })
})
