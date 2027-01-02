/**
 * A declared spec whose path the secret classifier names (`services/credentials/openapi.yaml`, `credentials.yaml`) still
 * reaches the declared-route surface of the ONE surface walk, while the published docs keep withholding the path list:
 *   1. TP: both path shapes yield their operations on the session static surface and as Phase-0 endpoints;
 *   2. clean twin: real credential documents add no route and no value, and their paths stay out of the topology docs;
 *   3. the walk's memo seal covers those specs, and pruned / ignored trees stay excluded.
 * Hermetic (temp repo), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const spec = (path: string): string =>
  JSON.stringify({ openapi: '3.0.0', paths: { [path]: { get: { responses: {} } } } })

function repo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-credential-spec-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

function sessionRoutes(t: TestContext, repoDir: string): string[] {
  const runId = 'run_credential_spec'
  const { store, events } = realRunStore(fn => t.after(fn), { runs: [runId] })
  const graph = { signal: new AbortController().signal, storage: store } as unknown as LiveRunGraph
  const surface = buildSessionStaticSurface({
    graph,
    run: store.run(runId),
    assignmentId: 'asg_credential_spec',
    repoDir,
    mountedRepos: [],
    deadlineMs: Number.POSITIVE_INFINITY,
  })
  assert.equal(events('session.static_surface.built').length, 1)
  return surface.routeIr.map(r => r.pathTemplate).sort()
}

const topologyRoutes = (root: string): string[] =>
  buildSurfaceTopology(root, null)
    .openapiRoutes.records.map(r => r.pathTemplate)
    .sort()

const SPECS = {
  'openapi.json': spec('/items'),
  'services/credentials/openapi.json': spec('/credentials/{id}'),
  'specs/credentials.yaml': 'openapi: 3.0.0\npaths:\n  /api-keys:\n    get:\n      responses: {}\n',
}

test('specs of a credential service reach the session surface and Phase-0', t => {
  const root = repo(t, SPECS)
  assert.deepEqual(sessionRoutes(t, root), ['/api-keys', '/credentials/:id', '/items'])
  const signal = new AbortController().signal
  const delta = extractCodeRoutesDelta(
    { root },
    ['http://app.test'],
    { canRead: () => true },
    signal,
  )
  assert.equal(delta.endpoints.length, 3)
  assert.deepEqual(delta.truncations, [])
})

test('clean twin: credential documents add no route, and no sensitive path or value is published', t => {
  const root = repo(t, {
    ...SPECS,
    'config/credentials.json': '{"token":"CANARY"}',
    'config/secrets.yaml': 'token: CANARY\n',
    '.aws/credentials': 'CANARY\n',
    '.git/openapi.json': spec('/git'),
    'credentials/node_modules/dep/openapi.json': spec('/vendored'),
    'credentials/skipped/openapi.json': spec('/ignored'),
    '.gitignore': 'skipped/\n',
  })
  const topology = buildSurfaceTopology(root, null)
  assert.deepEqual(topologyRoutes(root), ['/api-keys', '/credentials/:id', '/items'])
  assert.equal(topology.digest.repoFiles, '.gitignore\nopenapi.json\n')
  assert.doesNotMatch(topology.digest.repoTree, /credentials|secrets|\.git\/|\.aws/)
  assert.equal(topology.digest.telemetry.truncated, 0)
  assert.doesNotMatch(JSON.stringify(topology), /CANARY/)
})

test('an edited or added credential-service spec breaks the memo seal', async t => {
  const root = repo(t, SPECS)
  await delay(250) // past the window in which a fresh write is never memoized
  const settled = buildSurfaceTopology(root, null)
  assert.equal(buildSurfaceTopology(root, null), settled)
  writeFileSync(join(root, 'services/credentials/openapi.json'), spec('/credentials/{no}'))
  assert.deepEqual(topologyRoutes(root), ['/api-keys', '/credentials/:no', '/items'])
  await delay(250)
  buildSurfaceTopology(root, null)
  writeFileSync(join(root, 'services/credentials/extra.json'), spec('/rotations'))
  assert.ok(topologyRoutes(root).includes('/rotations'))
})
