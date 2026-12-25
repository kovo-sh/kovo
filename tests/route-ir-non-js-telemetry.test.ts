/**
 * Route-IR walk coverage telemetry: an empty walk says WHY it is empty, kind-generically (no language vocabulary).
 *   1. a repo with no file of the requested kind (e.g. only templates, docs and config) yields `no_eligible_files` with a
 *      non-zero `ineligibleFiles` count, on the disk walk, the listed-path read, and the in-memory selection alike;
 *   2. a repo with files of the kind keeps its normal indexing and reports `emptyReason: null`;
 *   3. kind files that fail the content test (non-spec JSON) report `no_retained_files`; kind files every ceiling dropped
 *      report `truncated`. Pruned / ignored trees never count toward coverage.
 *   4. production readers keep it: `extractDeclaredRouteIR` returns the walk coverage on `RouteIRResult`, the seam
 *      surface bumps `surface.openapi_routes.{eligible_files,ineligible_files,empty.<reason>}`, and the session static
 *      surface puts it on `session.static_surface.built` as `routeIrCoverage`.
 * Hermetic (temp repo), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import { bumpSurfaceTopology } from '../src/server/engine/coding-swarm/seam-surface.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'
import {
  DEFAULT_ROUTE_IR_BUDGET,
  readRouteIRPaths,
  selectRouteIRFiles,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-route-ir-coverage-'))
  roots.push(root)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

const NO_SOURCE: Readonly<Record<string, string>> = {
  'lib/app_web/live/page.html.heex': '<div></div>\n',
  'docs/guide.md': '# guide\n',
  'config/app.toml': 'name = "app"\n',
  'node_modules/dep/index.js': 'module.exports = {}\n',
  'deps/vendored.heex': '<p></p>\n',
  '.gitignore': 'deps/\n',
}

describe('route-ir walk coverage telemetry', () => {
  it('reports no_eligible_files for a repo with no spec documents, without throwing', () => {
    const root = repo(NO_SOURCE)
    const walk = walkRouteIRFiles(root)
    assert.deepEqual(walk.files, [])
    assert.deepEqual(walk.truncated, [])
    // page.html.heex + guide.md + app.toml + .gitignore; pruned node_modules and ignored deps/ never count.
    assert.deepEqual(walk.coverage, {
      eligibleFiles: 0,
      ineligibleFiles: 4,
      emptyReason: 'no_eligible_files',
    })
  })

  it('keeps listed-path and in-memory coverage in parity with the disk walk', () => {
    const root = repo(NO_SOURCE)
    const listed = readRouteIRPaths(root, Object.keys(NO_SOURCE))
    assert.equal(listed.coverage.emptyReason, 'no_eligible_files')
    // The path list carries no gitignore semantics, so deps/vendored.heex counts; node_modules stays pruned.
    assert.equal(listed.coverage.ineligibleFiles, 5)
    const selected = selectRouteIRFiles(
      Object.entries(NO_SOURCE).map(([path, content]) => ({ path, content })),
    )
    assert.deepEqual(selected.files, [])
    assert.deepEqual(selected.coverage, {
      eligibleFiles: 0,
      ineligibleFiles: 5,
      emptyReason: 'no_eligible_files',
    })
  })

  it('preserves normal indexing for a repo with a spec document, emptyReason null', () => {
    const root = repo({
      'api/openapi.yaml': 'openapi: 3.0.0\npaths: {}\n',
      'api/openapi.min.json': '{"openapi":"3.0.0"}\n',
      'src/server.ts': 'export const handler = () => 1\n',
      'README.md': '# app\n',
    })
    const walk = walkRouteIRFiles(root)
    assert.deepEqual(
      walk.files.map(f => f.path),
      ['api/openapi.min.json', 'api/openapi.yaml'],
    )
    assert.deepEqual(walk.truncated, [])
    assert.deepEqual(walk.coverage, { eligibleFiles: 2, ineligibleFiles: 2, emptyReason: null })
  })

  it('separates no_retained_files and truncated from no_eligible_files', () => {
    const root = repo({ 'package.json': '{"name":"app"}\n', 'mix.exs': 'x\n' })
    const spec = walkRouteIRFiles(root)
    assert.deepEqual(spec.files, [])
    assert.deepEqual(spec.coverage, {
      eligibleFiles: 1,
      ineligibleFiles: 1,
      emptyReason: 'no_retained_files',
    })
    const big = repo({
      'api/openapi.json': JSON.stringify({ openapi: '3.0.0', info: 'a'.repeat(256) }),
    })
    const walk = walkRouteIRFiles(big, { ...DEFAULT_ROUTE_IR_BUDGET, maxFileBytes: 64 })
    assert.deepEqual(walk.files, [])
    assert.equal(walk.truncated[0]?.budget, 'maxFileBytes')
    assert.equal(walk.coverage.emptyReason, 'truncated')
  })
})

describe('route-ir walk coverage reaches production run output', () => {
  it('extractDeclaredRouteIR carries the walk coverage on its result (no silent drop)', () => {
    const root = repo(NO_SOURCE)
    const result = extractDeclaredRouteIR({ source: { kind: 'root', root }, signal: null })
    assert.deepEqual(result.records, [])
    assert.deepEqual(result.coverage, {
      eligibleFiles: 0,
      ineligibleFiles: 4,
      emptyReason: 'no_eligible_files',
    })
    const spec = { openapi: '3.0.0', paths: { '/items/{id}': { get: { responses: {} } } } }
    const withSpec = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'openapi.json', content: JSON.stringify(spec) }] },
      signal: null,
    })
    assert.equal(withSpec.records.length, 1)
    assert.deepEqual(withSpec.coverage, { eligibleFiles: 1, ineligibleFiles: 0, emptyReason: null })
  })

  it('the seam surface counters say why the declared-spec IR is empty', () => {
    const counters: Record<string, number> = {}
    const bump = (name: string, delta = 1): void => {
      counters[name] = (counters[name] ?? 0) + delta
    }
    bumpSurfaceTopology(bump, buildSurfaceTopology(repo(NO_SOURCE), null))
    assert.equal(counters['surface.openapi_routes.records'], 0)
    assert.equal(counters['surface.openapi_routes.eligible_files'], 0)
    assert.ok((counters['surface.openapi_routes.ineligible_files'] ?? 0) > 0)
    assert.equal(counters['surface.openapi_routes.empty.no_eligible_files'], 1)
  })

  it('session.static_surface.built reports routeIrCoverage', () => {
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const storage = {
      event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
        events.push({ kind, detail })
      },
    }
    const graph = { signal: new AbortController().signal, storage } as unknown as LiveRunGraph
    buildSessionStaticSurface({
      graph,
      run: { id: 'run_route_ir_coverage' } as Run,
      assignmentId: 'asg_route_ir_coverage',
      repoDir: repo(NO_SOURCE),
      mountedRepos: [],
      deadlineMs: Number.POSITIVE_INFINITY,
    })
    const built = events.find(e => e.kind === 'session.static_surface.built')?.detail
    assert.ok(built, 'session.static_surface.built emitted')
    assert.deepEqual(built.routeIrCoverage, {
      eligibleFiles: 0,
      ineligibleFiles: 4,
      emptyReason: 'no_eligible_files',
    })
  })
})
