/**
 * Declared-spec reads over an already-enumerated path list (the surface topology walk's `repo-files.txt`) are bounded
 * by the registered route-IR OOM guard BEFORE any content is read:
 *   1. a file over the per-file or remaining total-byte ceiling is never read (reported as a `truncated` row), and a
 *      non-spec JSON / YAML file refunds its bytes at once, so it never holds the total budget;
 *   2. the surface topology builds its advisory OpenAPI routes through that budgeted reader (`seam-surface.ts` holds no
 *      raw `node:fs` read of its own) and still publishes the declared routes.
 * Hermetic (temp repo), < 5s.
 */
import assert from 'node:assert/strict'
import fs, { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  DECLARED_SPEC_ROUTE_IR_BUDGET,
  readRouteIRPaths,
} from '../src/server/discovery/route-ir/walker.ts'
import { buildSurfaceTopology } from '../src/server/engine/coding-swarm/seam-surface.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-spec-listed-'))
  roots.push(root)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

const spec = (path: string, pad = 0): string =>
  `openapi: 3.0.0\ninfo:\n  title: t\n  version: "1"\npaths:\n  ${path}:\n    get:\n      responses:\n        "200":\n          description: ok\n${'#'.repeat(pad)}\n`

/** Record every path `readFileSync` is asked for while `fn` runs (live ESM bindings re-synced both ways). */
function recordReads<T>(fn: () => T): { readonly result: T; readonly reads: string[] } {
  const original = fs.readFileSync
  const reads: string[] = []
  fs.readFileSync = ((p: fs.PathOrFileDescriptor, ...rest: unknown[]) => {
    reads.push(String(p))
    return (original as (...a: unknown[]) => unknown)(p, ...rest)
  }) as typeof fs.readFileSync
  syncBuiltinESMExports()
  try {
    return { result: fn(), reads }
  } finally {
    fs.readFileSync = original
    syncBuiltinESMExports()
  }
}

describe('declared-spec listed-path reads', () => {
  it('admits each file against the byte ceilings before reading it and refunds non-spec content', () => {
    const root = repo({
      'a/api.yaml': spec('/alpha'),
      'b/package-lock.json': `{"lockfileVersion":3,"pad":"${'x'.repeat(600)}"}`,
      'c/huge.json': `{"openapi":"3.0.0","pad":"${'x'.repeat(5000)}"}`,
      'd/later.yaml': spec('/delta', 900),
      'e/after.yaml': spec('/epsilon'),
    })
    const aBytes = fs.statSync(join(root, 'a/api.yaml')).size
    const lockBytes = fs.statSync(join(root, 'b/package-lock.json')).size
    const dBytes = fs.statSync(join(root, 'd/later.yaml')).size
    // Room for the lockfile alone, never for the lockfile + the later spec (so only a refund lets `e` in), never for `d`.
    const budget = {
      ...DECLARED_SPEC_ROUTE_IR_BUDGET,
      maxFileBytes: 4096,
      maxTotalBytes: aBytes + lockBytes + 10,
    }
    assert.ok(dBytes > lockBytes + 10)
    const paths = [
      'e/after.yaml',
      'a/api.yaml',
      'b/package-lock.json',
      'c/huge.json',
      'd/later.yaml',
    ]
    const { result, reads } = recordReads(() =>
      readRouteIRPaths(root, paths, 'declared_spec', budget),
    )

    assert.deepEqual(
      result.files.map(f => f.path),
      ['a/api.yaml', 'e/after.yaml'],
      'the refunded lockfile never crowds out a later spec',
    )
    assert.ok(!reads.some(p => p.endsWith('c/huge.json')), 'per-file ceiling: never read')
    assert.ok(!reads.some(p => p.endsWith('d/later.yaml')), 'total-byte ceiling: never read')
    assert.ok(
      reads.some(p => p.endsWith('b/package-lock.json')),
      'non-spec JSON is read, then refunded',
    )
    assert.deepEqual(result.truncated.map(t => [t.budget, t.dropped]).sort(), [
      ['maxFileBytes', 1],
      ['maxTotalBytes', 1],
    ])
  })

  it('routes the surface topology through the budgeted reader and still publishes declared routes', () => {
    const root = repo({
      'api/openapi.yaml': spec('/projects/{id}'),
      'data/fixtures.json': `{"rows":[${'1,'.repeat(200)}1]}`,
      'src/index.ts': 'export {}\n',
    })
    const topology = buildSurfaceTopology(root)
    assert.deepEqual(
      topology.openapiRoutes.records.map(r => [r.opKey, r.sourceFile]),
      [['http:GET /projects/:id', 'api/openapi.yaml']],
    )
    const listed = extractDeclaredRouteIR({
      source: { kind: 'listed', root, paths: topology.digest.repoFiles.split('\n') },
      signal: null,
    })
    assert.deepEqual(listed, topology.openapiRoutes)

    const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
    const fsEdges = extractResolvedImports(
      'src/server/engine/coding-swarm/seam-surface.ts',
      loadResolverConfig(repoRoot),
    ).filter(e => e.isNodeBuiltin && /^(node:)?fs(\/|$)/.test(e.specifier))
    assert.deepEqual(
      fsEdges.map(e => e.specifier),
      [],
      'seam-surface reads no repo file outside the budgeted walker',
    )
  })
})
