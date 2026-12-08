/**
 * Coverage-loop funnel ledger: the run session persists the secret-free Stage-0 static surface
 * (`static_surface_rows`, hashed `sink_key` / `line_key`) with a live telemetry counter
 * (`session.static_surface.index_persisted`). Hermetic (real Store, fake drivers), < 5s.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { newRun } from '../src/domain.ts'
import { lineKey, sinkKey } from '../src/server/discovery/audit/sink-digest.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://funnel.example.test'
const HEX64 = /^[0-9a-f]{64}$/
/** Unique body token: must never reach a ledger row or event. */
const BODY_TOKEN = 'funnelBodyMarker'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

function fixtureRepo(): string {
  const root = tmp('kovo-funnel-repo-')
  const files: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'svc', dependencies: { express: '4' } }),
    'server.ts': [
      "import express from 'express'",
      "import { exec } from 'node:child_process'",
      'const app = express()',
      "app.get('/api/tools/run', (req, res) => {",
      '  runTool(String(req.query.target), res)',
      '})',
      'function runTool(target: string, res: any) {',
      `  exec('${BODY_TOKEN} ' + target, (_e, out) => res.send(out))`,
      '}',
      "app.get('/api/items/:id', (req, res) => res.json({ id: req.params.id }))",
      'app.listen(3000)',
      '',
    ].join('\n'),
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function openRun(): { store: Store; runId: string } {
  const store = new Store(tmp('kovo-funnel-store-'), { ftsMode: 'preview' })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Funnel ledger target',
    seeds: [ORIGIN],
    environment: 'public',
    includeSubdomains: false,
  })
  const run = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Funnel ledger attribution',
      capabilityTier: 2,
    }),
  )
  return { store, runId: run.id }
}

const runEvents = (store: Store, runId: string, kind: string) =>
  (
    store.client
      .prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id')
      .all(runId, kind) as Array<{ detail: string }>
  ).map(r => JSON.parse(r.detail) as Record<string, unknown>)

function buildSurface(store: Store, runId: string, repoDir: string | null) {
  const graph = { signal: new AbortController().signal, storage: store } as unknown as LiveRunGraph
  return buildSessionStaticSurface({
    graph,
    run: { id: runId } as never,
    assignmentId: 'asg_funnel',
    repoDir,
    approvedOrigins: [ORIGIN],
    livePaths: [],
    runtimeServerActions: [],
  })
}

describe('funnel ledger attribution', () => {
  it('persists hashed, secret-free static_surface_rows and emits index_persisted + sink digest', async () => {
    const { store, runId } = openRun()
    try {
      const repo = fixtureRepo()
      const surface = buildSurface(store, runId, repo)
      surface.release()
      assert.ok(surface.sinkHypotheses.length > 0, 'fixture compiles a sink hypothesis')
      const rows = store.client
        .prepare('SELECT * FROM static_surface_rows WHERE run_id = ? ORDER BY row_kind, sink_line')
        .all(runId) as Array<Record<string, unknown>>
      const routes = rows.filter(r => r.row_kind === 'route')
      const sinks = rows.filter(r => r.row_kind === 'sink_hypothesis')
      assert.ok(routes.length >= 2, 'one route row per route IR record')
      assert.equal(sinks.length, surface.sinkHypotheses.length)
      for (const r of rows) {
        assert.match(String(r.sink_key), HEX64)
        assert.match(String(r.line_key), HEX64)
      }
      const sink = sinks[0]!
      assert.equal(
        sink.sink_key,
        sinkKey('server.ts', 'runTool'),
        'sink_key = (file, enclosing function)',
      )
      assert.equal(sink.line_key, lineKey('server.ts', Number(sink.sink_line)))
      assert.equal(sink.family, 'high_impact')
      assert.equal(sink.method, 'GET')
      assert.equal(sink.path_template, '/api/tools/run')
      assert.equal(sink.truncated, 0)
      assert.ok(!JSON.stringify(rows).includes(BODY_TOKEN), 'zero raw source in any row')

      const [persisted] = runEvents(store, runId, 'session.static_surface.index_persisted')
      assert.ok(persisted, 'index_persisted counter emitted')
      assert.equal(persisted.storage, 'sqlite')
      assert.equal(persisted.persisted, rows.length)
      assert.ok(Number(persisted.persisted) > 0)
      assert.equal(persisted.truncated, false)
      const [digest] = runEvents(store, runId, 'session.sink_compiler.digest')
      assert.equal(digest?.distinctSinkKeys, 1)
      assert.match(String(digest?.sinkKeySetDigest), HEX64)
      const telemetry = JSON.stringify([persisted, digest])
      assert.ok(
        !telemetry.includes('server.ts') && !telemetry.includes('/api/'),
        'hashed keys only',
      )

      // Idempotent re-persist: the run's rows are replaced, never duplicated.
      buildSurface(store, runId, repo).release()
      const again = store.client
        .prepare('SELECT COUNT(*) AS n FROM static_surface_rows WHERE run_id = ?')
        .get(runId) as { n: number }
      assert.equal(again.n, rows.length)
      // The lazy tables stay schema-verified once created.
      Store.verifySchema(store.client)
      store.client.exec('ALTER TABLE static_surface_rows ADD COLUMN raw_slice TEXT')
      assert.throws(() => Store.verifySchema(store.client), /static_surface_rows\.raw_slice/)
    } finally {
      await disposeRunScope(runId)
      store.close()
    }
  })
})
