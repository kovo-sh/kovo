/**
 * Multi-layer `/surface/` projection (C39-W0-C) through the runtime surface binding:
 *   Layer 1 declared-spec route IR + route-bound sink hypotheses and Layer 2 framework-independent source-module frontier
 *   (white-box, accelerated). Projection is `$0`: the binding owns no transport, so it dials no target exchange.
 *
 *   1. a repo declaring an OpenAPI document emits route IR (+ the sink-hypotheses document) + source modules;
 *   2. a custom-router repo with no declared spec (zero IR routes) still yields a non-empty source-module frontier;
 *   3. a black-box scan (`repoDir: null`) projects only the base documents.
 *
 * Hermetic (temp repos), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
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

function bind(repoDir: string | null) {
  const counters: Record<string, number> = {}
  const binding = createRuntimeSurfaceBinding({
    origin: ORIGIN,
    targetUrl: TARGET_URL,
    repoDir,
    personas: [{ name: 'beta', tenant: 't1', role: 'viewer', cookies: { sid: PERSONA_COOKIE } }],
    listTemplates: () => [],
    rolePairs: () => [],
    bump: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
  })
  return { binding, counters }
}

const readDoc = (dir: string, name: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(dir, name), 'utf8')) as Record<string, unknown>

/** Secret-free projection invariants shared by every scan shape. */
function assertSecretFree(
  dir: string,
  res: Awaited<ReturnType<ReturnType<typeof bind>['binding']['project']>>,
): void {
  for (const gone of ['openapi.json', 'js-routes.json', 'graphql-schema.json'])
    assert.ok(!res.filesWritten.includes(gone), gone)
  const bytes = res.filesWritten.map(n => readFileSync(join(dir, n), 'utf8')).join('\n')
  assert.ok(!bytes.includes(PERSONA_COOKIE), 'persona credentials never reach /surface/')
}

describe('projectCodingSurface multi-layer discovery (route IR, source modules)', () => {
  it('route-ir.json projects spec documents that failed to parse (never a silent drop)', async () => {
    const repo = writeRepo({
      'openapi.json': JSON.stringify({
        openapi: '3.0.0',
        paths: { '/a': { get: { responses: {} } } },
      }),
      'broken.yaml': 'openapi: 3.0.0\ninfo:\n  title: no paths here\n',
    })
    const outDir = join(tmp('kovo-c39-ir-out-'), 'surface')
    await bind(repo).binding.project({ outDir, mode: 'accelerated' })
    const ir = readDoc(outDir, 'route-ir.json') as { diagnostics: { parseFailures: number } }
    assert.deepEqual(ir.diagnostics, { parseFailures: 1 })
  })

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
    const { binding, counters } = bind(repo)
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
      diagnostics: { parseFailures: number }
    }
    assert.deepEqual(ir.diagnostics, { parseFailures: 0 })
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
    assertSecretFree(outDir, res)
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
    const { binding, counters } = bind(repo)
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
    assert.equal(counters['surface.repo_topology.files'], 3, 'Cargo.toml + both sources')
    assert.ok(
      res.filesWritten.includes('repo-files.txt') && res.filesWritten.includes('repo-tree.md'),
    )
    assertSecretFree(outDir, res)
  })

  it('black-box scan (repoDir: null) projects the base documents', async () => {
    const outDir = join(tmp('kovo-c39-bb-out-'), 'surface')
    const { binding, counters } = bind(null)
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
    assertSecretFree(outDir, res)
  })
})
