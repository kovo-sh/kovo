/**
 * Shared-plane static leads (Council #49 Move 5A): the hosted runtime republishes its already-projected `$0` static layers into the run-shared
 * `/kovo-shared` plane as `sink-hypotheses.jsonl` + `source-modules.jsonl`, so the Coordinator and every worker read
 * non-AuthZ static sink leads in the container, and the same projection seeds `coverage.seeded.sink_hypotheses`.
 *
 *   1. project first, then seed the plane (the usual order): both JSONL docs land with one valid record per line, and
 *      the plane / `/surface/` / coverage-seed counters all agree with the projection's own counts;
 *   2. seed first, then project: the projection republishes into the already-seeded plane;
 *   3. black-box (`repoDir: null`): the plane stays empty of static-lead docs.
 *
 * Note: the projector's route IR is declared-spec only, and `buildSinkEntryIndex` drops declared-spec records (no handler
 * body), so this fixture compiles zero sink hypotheses today; the sink assertions pin count parity, not a minimum.
 *
 * Hermetic (temp repos, no network), < 5s.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createRuntimeSurfaceBinding } from '../src/server/app/kovo-scan-runtime-surface.ts'
import { createRuntimeCoverageBinding } from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://127.0.0.1:7349'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

/** Declared-spec repo whose route parameter flows into a filesystem read. */
function specRepo(): string {
  const root = tmp('kovo-static-leads-repo-')
  const files: Record<string, string> = {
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
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function bind(repoDir: string | null) {
  const counters: Record<string, number> = {}
  const bump = (name: string, delta = 1): void => {
    counters[name] = (counters[name] ?? 0) + delta
  }
  const surface = createRuntimeSurfaceBinding({
    origin: ORIGIN,
    targetUrl: `${ORIGIN}/`,
    repoDir,
    personas: [{ name: 'alice', tenant: 't1', role: 'member' }],
    listTemplates: () => [],
    rolePairs: () => [],
    bump,
  })
  const coverage = createRuntimeCoverageBinding({
    origin: ORIGIN,
    personas: [{ id: 'alice', authenticated: true }],
    whiteBox: repoDir !== null,
    factLog: { getExchange: () => undefined, orderedExchanges: () => [] } as unknown as HostFactLog,
    bump,
  })
  after(() => coverage.dispose())
  const project = async () =>
    coverage.seedFromProjection(
      await surface.project({
        outDir: join(tmp('kovo-static-leads-out-'), 'surface'),
        mode: 'accelerated',
      }),
      surface.read(),
    )
  return { surface, project, counters }
}

/** The plane root as `prepareRunSharedDir` leaves it: created by the host before any seeding. */
function plane(): string {
  const shared = join(tmp('kovo-static-leads-plane-'), 'shared')
  mkdirSync(shared, { mode: 0o750 })
  return shared
}

function jsonl(path: string): Record<string, unknown>[] {
  const text = readFileSync(path, 'utf8')
  if (text === '') return []
  assert.ok(text.endsWith('\n'), 'every record is newline-terminated')
  return text
    .trimEnd()
    .split('\n')
    .map(line => {
      const rec: unknown = JSON.parse(line)
      assert.ok(rec && typeof rec === 'object' && !Array.isArray(rec), line)
      return rec as Record<string, unknown>
    })
}

describe('static leads in the run-shared plane', () => {
  it('project then seed: sink-hypotheses.jsonl + non-empty source-modules.jsonl, counters agree', async () => {
    const { surface, project, counters } = bind(specRepo())
    const res = await project()
    assert.ok(res.routeIr && res.sourceModules, 'accelerated white-box runs the static layers')
    const shared = plane()
    surface.seedSharedPlane(shared)

    const sinks = jsonl(join(shared, 'sink-hypotheses.jsonl'))
    assert.equal(sinks.length, res.routeIr.sinkHypotheses)
    for (const h of sinks) {
      assert.equal(typeof h.id, 'string')
      assert.equal(typeof h.file, 'string')
      assert.equal(typeof h.line, 'number')
      assert.ok(!('codeSlice' in h), 'locations only, never source text')
    }
    const mods = jsonl(join(shared, 'source-modules.jsonl'))
    assert.equal(mods.length, res.sourceModules.modules)
    assert.ok(mods.some(m => m.rel === 'src/server/files.ts'))
    assert.equal(statSync(join(shared, 'sink-hypotheses.jsonl')).mode & 0o777, 0o644)
    assert.ok(existsSync(join(shared, 'repo-tree.md')), 'topology docs still seeded')

    assert.equal(counters['surface.sink_hypotheses'], res.routeIr.sinkHypotheses)
    assert.equal(counters['surface.shared_plane.sink_hypotheses'], sinks.length)
    assert.equal(
      counters['coverage.seeded.sink_hypotheses'],
      sinks.length,
      'seed reads the same doc',
    )
    assert.equal(counters['surface.shared_plane.source_modules'], mods.length)
    assert.ok(mods.length > 0 && (counters['coverage.seeded.source_modules'] ?? 0) > 0)
    assert.equal(counters['surface.mounted'], 1)
  })

  it('seed then project: the projection republishes into the already-seeded plane', async () => {
    const { surface, project, counters } = bind(specRepo())
    const shared = plane()
    surface.seedSharedPlane(shared)
    assert.ok(!existsSync(join(shared, 'sink-hypotheses.jsonl')), 'nothing projected yet')
    const res = await project()
    assert.ok(existsSync(join(shared, 'sink-hypotheses.jsonl')), 'republished by the projection')
    assert.equal(jsonl(join(shared, 'sink-hypotheses.jsonl')).length, res.routeIr!.sinkHypotheses)
    assert.ok(jsonl(join(shared, 'source-modules.jsonl')).length > 0)
    assert.equal(counters['surface.shared_plane.sink_hypotheses'], res.routeIr!.sinkHypotheses)
  })

  it('black-box: no repo, no static-lead docs in the plane', async () => {
    const { surface, project, counters } = bind(null)
    await project()
    const shared = plane()
    surface.seedSharedPlane(shared)
    for (const f of ['sink-hypotheses.jsonl', 'source-modules.jsonl', 'repo-tree.md'])
      assert.ok(!existsSync(join(shared, f)), f)
    assert.equal(counters['surface.shared_plane.sink_hypotheses'], undefined)
    assert.equal(counters['coverage.seeded.sink_hypotheses'], undefined)
  })
})
