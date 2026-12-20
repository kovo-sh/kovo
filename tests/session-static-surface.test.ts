/**
 * Run-session static surface: ONE deterministic declared-spec pass per run over every mounted workspace unit
 * (OpenAPI / Swagger route IR + declared GraphQL SDL operations), structured counts-only telemetry, and empty surfaces
 * for black-box / aborted runs. The retired static policy / ORM extractors leave `policyLeads` / `hostRolePremises`
 * empty and stage nothing on the plane.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'

const roots: string[] = []
after(() => {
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
    // Retired static extractors: empty leads / premises, no obligation / policy / sink-index telemetry.
    assert.deepEqual(surface.policyLeads, [])
    assert.deepEqual(surface.hostRolePremises, [])
    for (const retired of [
      'obligations',
      'policyLeads',
      'entrypointSinkIndex',
      'policySyntaxCoverage',
    ])
      assert.equal(Object.hasOwn(built, retired), false, `${retired} telemetry retired`)
    // Unread static-surface stages stay retired: no restricted-field premise / advisory lead / mount-prefix counts.
    for (const retired of ['restrictedFieldPremises', 'advisoryPolicyLeads', 'policyMountPrefixes'])
      assert.equal(Object.hasOwn(built, retired), false, `${retired} telemetry retired`)
    assert.equal(kinds.includes('discovery.restricted_field_premises_extracted'), false)
    for (const retired of ['obligations', 'restrictedFieldPremises', 'advisoryPolicyLeads'])
      assert.equal(Object.hasOwn(surface, retired), false, `surface.${retired} retired`)
    assert.equal(
      kinds.some(
        k => k.startsWith('session.entrypoint_sink_index') || k === 'session.polyglot_parse',
      ),
      false,
      'no sink index staged and no grammar worker phase',
    )
    // Secret-free, counts-only telemetry: no repo paths or source text in any event detail.
    assert.ok(!JSON.stringify(events).includes('apps/'), 'no repo paths in telemetry')
    assert.equal(kinds.includes('session.advisory_stage.degraded'), false)
  })

  test('declared GraphQL SDL documents feed diskSdlOperations; code-first source is never pre-harvested', () => {
    const root = fixture({
      'schema/app.graphql':
        'type Query {\n  project(id: ID!): Project\n}\n\ntype Mutation {\n  archiveProject(id: ID!): Project\n}\n',
      'api/resolvers.ts': 'export const typeDefs = gql`\n  type Query {\n    hidden: Int\n  }\n`\n',
    })
    const { graph, events } = fakeGraph()
    const surface = buildSessionStaticSurface({
      graph,
      run: RUN,
      assignmentId: 'asg_sdl',
      repoDir: root,
      deadlineMs: Number.POSITIVE_INFINITY,
    })
    assert.deepEqual(
      surface.diskSdlOperations.map(o => `${o.type}.${o.field}@${o.file}:${o.line}`),
      ['Query.project@schema/app.graphql:2', 'Mutation.archiveProject@schema/app.graphql:6'],
    )
    const built = events.find(e => e.kind === 'session.static_surface.built')!.detail
    assert.equal(built.sdlOperations, 2)
    assert.equal(built.sdlTruncated, false)
    assert.equal(built.reposIndexed, 1, 'the SDL walk counts toward repo coverage')
    assert.ok(!JSON.stringify(events).includes('app.graphql'), 'telemetry stays counts-only')
  })

  test('a passed deadline degrades every stage (aborted) and never walks the repo', () => {
    const { graph, events } = fakeGraph()
    const surface = buildSessionStaticSurface({
      graph,
      run: RUN,
      assignmentId: 'asg_deadline',
      repoDir: fixture(MONOREPO),
      deadlineMs: Date.now() - 1,
    })
    assert.equal(surface.routeIr.length + surface.diskSdlOperations.length, 0)
    const degraded = events.filter(e => e.kind === 'session.advisory_stage.degraded')
    assert.ok(degraded.length > 0, 'degraded stages are reported, never silent')
  })

  test('black-box and aborted runs produce an empty surface with zero events', () => {
    const blackBox = fakeGraph()
    const empty = buildSessionStaticSurface({
      graph: blackBox.graph,
      run: RUN,
      assignmentId: 'asg_3',
      repoDir: null,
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
      deadlineMs: Number.POSITIVE_INFINITY,
    })
    assert.equal(none.routeIr.length, 0)
    assert.equal(aborted.events.length, 0)
  })
})
