/**
 * Multi-layer `/surface/` projection (C39-W0-C) through the shared projector `runCell` drives (`projectCodingSurface`):
 *   advisory declared-spec routes (`openapi-routes.jsonl`, read from the ONE topology walk) and Layer 2
 *   framework-independent source-module frontier (white-box, accelerated). Projection is `$0`: the projector owns no
 *   transport, so it dials no target exchange.
 *
 *   1. a repo declaring an OpenAPI document emits advisory routes + source modules (no sink-hypotheses document);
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
import {
  projectCodingSurface,
  type ProjectCodingSurfaceResult,
  type SurfaceMode,
} from '../src/server/app/coding-surface-projector.ts'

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

function project(
  repoDir: string | null,
  outDir: string,
  mode: SurfaceMode,
): Promise<ProjectCodingSurfaceResult> {
  return projectCodingSurface({
    outDir,
    targetUrl: TARGET_URL,
    allowedOrigins: [ORIGIN],
    repoDir,
    personas: [{ name: 'beta', tenant: 't1', role: 'viewer', cookies: { sid: PERSONA_COOKIE } }],
    mode,
    capturedWireTemplates: [],
    readRoleDenials: () => [],
  })
}

const readDoc = (dir: string, name: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(dir, name), 'utf8')) as Record<string, unknown>

/** Secret-free projection invariants shared by every scan shape. */
function assertSecretFree(dir: string, res: ProjectCodingSurfaceResult): void {
  for (const gone of ['openapi.json', 'js-routes.json', 'graphql-schema.json'])
    assert.ok(!res.filesWritten.includes(gone), gone)
  const bytes = res.filesWritten.map(n => readFileSync(join(dir, n), 'utf8')).join('\n')
  assert.ok(!bytes.includes(PERSONA_COOKIE), 'persona credentials never reach /surface/')
}

describe('projectCodingSurface multi-layer discovery (route IR, source modules)', () => {
  it('declared-spec projection counts spec documents that failed to parse (never a silent drop)', async () => {
    const repo = writeRepo({
      'openapi.json': JSON.stringify({
        openapi: '3.0.0',
        paths: { '/a': { get: { responses: {} } } },
      }),
      'broken.yaml': 'openapi: 3.0.0\ninfo:\n  title: no paths here\n',
    })
    const outDir = join(tmp('kovo-c39-ir-out-'), 'surface')
    const res = await project(repo, outDir, 'accelerated')
    assert.equal(res.routeIr?.parseFailures, 1)
    assert.equal(res.routeIr?.records, 1)
  })

  it('declared-spec repo emits advisory openapi-routes.jsonl + source modules, never sink hypotheses', async () => {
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
    const res = await project(repo, outDir, 'accelerated')

    assert.ok(res.routeIr, 'accelerated white-box runs Layer 1')
    assert.ok(res.routeIr.records >= 1)
    assert.equal(res.routeIr.routeFiles, 1)
    assert.ok(res.sourceModules && res.sourceModules.modules >= 1)
    assert.equal(res.sourceModules.languages['.ts'], 1)
    for (const f of ['openapi-routes.jsonl', 'source-modules.json'])
      assert.ok(res.filesWritten.includes(f), f)
    for (const gone of ['route-ir.json', 'sink-hypotheses.json'])
      assert.ok(!res.filesWritten.includes(gone), gone)
    assert.equal(res.routeIr.parseFailures, 0)

    const rows = readFileSync(join(outDir, 'openapi-routes.jsonl'), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { method: string; pathTemplate: string; sourceFile: string })
    assert.ok(
      rows.some(
        r =>
          r.method === 'GET' &&
          r.pathTemplate === '/files/:name' &&
          r.sourceFile === 'openapi.json',
      ),
      JSON.stringify(rows),
    )
    const mods = readDoc(outDir, 'source-modules.json') as {
      modules: { rel: string; routeRegistrations: number }[]
    }
    assert.equal(mods.modules[0]?.rel, 'src/server/files.ts')
    assert.ok(mods.modules[0]!.routeRegistrations >= 1)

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
    const res = await project(repo, outDir, 'accelerated')

    assert.equal(res.routeIr?.records, 0, 'no declared OpenAPI document => zero route IR records')
    assert.ok(
      res.sourceModules && res.sourceModules.modules > 0,
      'white-box denominator is never empty',
    )
    assert.equal(res.sourceModules.languages['.rs'], 2)
    assert.equal(res.sourceModules.modules, 2)
    const mods = readDoc(outDir, 'source-modules.json') as { modules: { rel: string }[] }
    assert.deepEqual(mods.modules.map(m => m.rel).sort(), ['src/jobs.rs', 'src/main.rs'])
    assert.equal(res.repoTopology?.files, 3, 'Cargo.toml + both sources')
    assert.ok(
      res.filesWritten.includes('repo-files.txt') && res.filesWritten.includes('repo-tree.md'),
    )
    assertSecretFree(outDir, res)
  })

  it('black-box scan (repoDir: null) projects the base documents', async () => {
    const outDir = join(tmp('kovo-c39-bb-out-'), 'surface')
    const res = await project(null, outDir, 'minimal')

    assert.equal(res.blackbox, true)
    assert.equal(res.routeIr, null)
    assert.equal(res.sourceModules, null)
    assert.deepEqual(res.filesWritten.sort(), [
      'personas.json',
      'role-denials.json',
      'target.json',
      'wire-templates.json',
    ])
    assert.equal(res.repoTopology, null, 'black-box runs walk no repository')
    assertSecretFree(outDir, res)
  })
})
