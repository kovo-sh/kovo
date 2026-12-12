/**
 * Run-session static surface: ONE static white-box pass per run over every mounted workspace unit (declared-spec route
 * IR -> sink hypotheses), structured counts-only telemetry, and empty surfaces for black-box / aborted runs. The Track d
 * entrypoint -> guard -> id -> sink index rides the SAME policy walk + polyglot IR (no extra grammar worker spawn) and is
 * staged in the run scratch root the live seam's sandbox publishes onto `/kovo-shared`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import { runtimeConfigEnv } from '../src/server/core/config/index.ts'
import { ENTRYPOINT_SINK_INDEX_DOC } from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import {
  closePolyglotParseClient,
  polyglotParseClientStats,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import type { Run } from '../src/server/store.ts'

const roots: string[] = []
after(async () => {
  await closePolyglotParseClient()
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-session-surface-'))
  roots.push(root)
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const pkg = (name: string, dependencies: Record<string, string> = {}): string =>
  JSON.stringify({ name, dependencies })

/** Next.js web app (Server Actions + an Express API) beside a sibling Next.js docs app; each declares OpenAPI. */
const MONOREPO: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'fx', private: true, workspaces: ['apps/*'] }),
  Dockerfile: 'FROM node:22\nCOPY apps/web ./apps/web\nCMD ["node","apps/web/server.js"]\n',
  'apps/web/package.json': pkg('@fx/web', { next: '15', react: '19', express: '4' }),
  'apps/web/app/projects/actions.ts':
    "'use server'\nexport async function archiveProject(projectId: string) {\n  return projectId\n}\n",
  'apps/web/app/projects/page.tsx':
    "import { archiveProject } from './actions'\nexport default function P() {\n  return archiveProject\n}\n",
  'apps/web/server.ts':
    "import express from 'express'\nconst app = express()\n" +
    "app.get('/api/projects/:id', (req, res) => res.json({}))\napp.listen(3000)\n",
  'apps/web/openapi.json': JSON.stringify({
    openapi: '3.0.0',
    paths: { '/api/projects/{id}': { get: { responses: {} } } },
  }),
  'apps/docs/package.json': pkg('@fx/docs', { next: '15', react: '19' }),
  'apps/docs/app/api/search/route.ts':
    'export async function GET() {\n  return Response.json({})\n}\n',
  'apps/docs/openapi.json': JSON.stringify({
    openapi: '3.0.0',
    paths: { '/api/search': { get: { responses: {} } } },
  }),
}

interface RecordedEvent {
  readonly kind: string
  readonly detail: Record<string, unknown>
}

function fakeGraph(
  signal = new AbortController().signal,
  directory?: string,
): {
  graph: LiveRunGraph
  events: RecordedEvent[]
} {
  const events: RecordedEvent[] = []
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
  }
  const store = directory === undefined ? storage : { ...storage, directory }
  return { graph: { signal, storage: store } as unknown as LiveRunGraph, events }
}

const RUN = { id: 'run_session_surface' } as Run

describe('session static surface', () => {
  test('one pass over every workspace unit: route IR spans sibling apps; counts-only telemetry', () => {
    const root = fixture(MONOREPO)
    const { graph, events } = fakeGraph()
    const surface = buildSessionStaticSurface({
      graph,
      run: RUN,
      assignmentId: 'asg_1',
      repoDir: root,
      runtimeServerActions: [],
      deadlineMs: Number.POSITIVE_INFINITY,
    })
    assert.deepEqual(
      surface.routeIr.map(r => r.sourceFile.split('/')[1]).sort(),
      ['docs', 'web'],
      'the host never guesses a deployed sub-app: both sibling apps contribute route IR',
    )
    const kinds = events.map(e => e.kind)
    assert.equal(kinds.filter(k => k === 'session.static_surface.built').length, 1)
    assert.equal(
      kinds.some(k => k.startsWith('session.sink_compiler.hypotheses')),
      false,
      'the session surface runs no sink-hypothesis compiler walk',
    )
    const built = events.find(e => e.kind === 'session.static_surface.built')!.detail
    assert.equal(built.routeIrRecords, 2)
    // Obligation-stage truncation / adapter faults are surfaced as counts, never dropped silently.
    assert.equal(built.obligationsTruncated, false)
    assert.equal(built.obligationsDropped, 0)
    assert.equal(built.obligationAdapterErrors, 0)
    assert.deepEqual(built.obligationAdapterFaults, [])
    // Unread static-surface stages stay retired: no restricted-field premise / advisory lead / mount-prefix counts.
    for (const retired of ['restrictedFieldPremises', 'advisoryPolicyLeads', 'policyMountPrefixes'])
      assert.equal(Object.hasOwn(built, retired), false, `${retired} telemetry retired`)
    assert.equal(kinds.includes('discovery.restricted_field_premises_extracted'), false)
    for (const retired of ['obligations', 'restrictedFieldPremises', 'advisoryPolicyLeads'])
      assert.equal(Object.hasOwn(surface, retired), false, `surface.${retired} retired`)
    // Secret-free, counts-only telemetry: no repo paths or source text in any event detail.
    assert.ok(!JSON.stringify(events).includes('apps/'), 'no repo paths in telemetry')
    assert.equal(kinds.includes('session.advisory_stage.degraded'), false)
  })

  test('Track d index: built from the policy walk + run IR, staged in the run scratch root', () => {
    const root = fixture({
      'app/views.py':
        'from flask import Flask\nimport subprocess\napp = Flask(__name__)\n\n' +
        "@app.route('/api/orgs/<org_id>/export')\n@login_required\ndef export_org(org_id):\n" +
        "    return subprocess.run(['tar', org_id])\n\n" +
        "@app.route('/api/orgs/<org_id>/public')\ndef public_org(org_id):\n    return org_id\n",
      'api/routes.ts':
        "import express from 'express'\nconst r = express.Router()\n" +
        "r.get('/api/items/:itemId', requireAuth, getItem)\nr.post('/api/items/:itemId', putItem)\n" +
        'function getItem(req) {\n  return req.params.itemId\n}\nfunction putItem(req) {\n  return req.body.ownerId\n}\n',
    })
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-session-surface-data-'))
    roots.push(dataDir)
    const { graph, events } = fakeGraph(new AbortController().signal, dataDir)
    const before = polyglotParseClientStats()
    buildSessionStaticSurface({
      graph,
      run: RUN,
      assignmentId: 'asg_index',
      repoDir: root,
      runtimeServerActions: [],
      deadlineMs: Date.now() + 30_000,
    })
    const after = polyglotParseClientStats()
    const kinds = events.map(e => e.kind)
    assert.equal(kinds.includes('session.advisory_stage.degraded'), false)
    // Zero extra grammar work: every spawn / call happened inside the policy phase (its own counts-only event).
    const parse = events.find(e => e.kind === 'session.polyglot_parse')?.detail
    assert.ok(parse, 'policy phase lowered the Python file')
    assert.equal(after.spawns - before.spawns, parse.spawns)
    assert.equal(after.calls - before.calls, parse.calls)
    const built = events.find(e => e.kind === 'session.static_surface.built')!.detail
    const counts = built.entrypointSinkIndex as Record<string, number>
    assert.equal(counts.irFiles, 1)
    assert.equal(counts.entrypoint, 4)
    assert.equal(
      counts.unguardedAmongGuarded,
      2,
      'public_org + putItem diverge from guarded siblings',
    )
    assert.ok(kinds.includes('session.entrypoint_sink_index.staged'))
    const runRoot = resolveRunScratchRoot(dataDir, RUN.id, runtimeConfigEnv())
    assert.ok(runRoot, 'run id is a custody token')
    const rows = readFileSync(join(runRoot, ENTRYPOINT_SINK_INDEX_DOC), 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { kind: string; at: string; symbol: string })
    const at = (kind: string, symbol: string): string | undefined =>
      rows.find(r => r.kind === kind && r.symbol === symbol)?.at
    assert.equal(at('entrypoint', 'public_org'), 'app/views.py:10')
    assert.equal(at('entrypoint', 'putItem'), 'api/routes.ts:4')
    assert.equal(at('sink', 'export_org'), 'app/views.py:8')
    assert.ok(!JSON.stringify(events).includes('views.py'), 'telemetry stays counts-only')
  })

  test('a fake storage without a data dir reports the index unstaged (never silent)', () => {
    const { graph, events } = fakeGraph()
    buildSessionStaticSurface({
      graph,
      run: RUN,
      assignmentId: 'asg_unstaged',
      repoDir: fixture({ 'api/routes.ts': "app.get('/api/x/:id', h)\n" }),
      runtimeServerActions: [],
      deadlineMs: Number.POSITIVE_INFINITY,
    })
    const unstaged = events.find(e => e.kind === 'session.entrypoint_sink_index.unstaged')
    assert.equal(unstaged?.detail.reason, 'write_failed')
  })

  test('black-box and aborted runs produce an empty surface with zero events', () => {
    const blackBox = fakeGraph()
    const empty = buildSessionStaticSurface({
      graph: blackBox.graph,
      run: RUN,
      assignmentId: 'asg_3',
      repoDir: null,
      runtimeServerActions: [],
      deadlineMs: Number.POSITIVE_INFINITY,
    })
    assert.equal(empty.routeIr.length + empty.diskSdlOperations.length, 0)
    assert.equal(blackBox.events.length, 0)
    const controller = new AbortController()
    controller.abort()
    const aborted = fakeGraph(controller.signal)
    const none = buildSessionStaticSurface({
      graph: aborted.graph,
      run: RUN,
      assignmentId: 'asg_4',
      repoDir: fixture(MONOREPO),
      runtimeServerActions: [],
      deadlineMs: Number.POSITIVE_INFINITY,
    })
    assert.equal(none.routeIr.length, 0)
    assert.equal(aborted.events.length, 0)
  })
})
