/**
 * Proof (P1 candidate 8, `silent-truncation-dual-path-budget`) — Rung-1, hermetic, < 5s.
 *
 * Phase-0 builds a `StaticWorkspaceSnapshot` with `maxFiles` only, so the snapshot's default per-file byte cap
 * (256 KiB) applies to its `sourceByPath` cache. The repo-root walk admits declared-spec documents up to
 * `DECLARED_SPEC_MAX_FILE_BYTES` (16 MiB). A real-sized (> 256 KiB) OpenAPI document must therefore reach the route IR
 * in EVERY configuration `resolveStaticSnapshot` produces (mounted repos dir alone, repos dir + injected snapshot,
 * injected snapshot alone): Phase-0 hands the route IR the snapshot's own walk root, never its narrower source cache.
 * Driven end to end through `runPhase0Recon` -> `finalizePhase0DiscoverySurface` (Tier 0: zero live requests).
 *
 * Clean twin: a small spec persists the same endpoints in every configuration (must keep passing).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { isSdlSourcePath } from '../src/server/discovery/providers/phase0/static-routes.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
  getOrBuildStaticWorkspaceSnapshot,
} from '../src/server/static-workspace-snapshot.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4010'
// Mirrors phase0-recon.ts STATIC_SNAPSHOT_MAX_FILES (the only option Phase-0 passes to the snapshot builder).
const PHASE0_SNAPSHOT_OPTIONS = { maxFiles: 20_000, retainSource: isSdlSourcePath } as const

function openApiYaml(padBytes: number): string {
  const pad = 'x'.repeat(padBytes)
  return [
    'openapi: 3.0.3',
    'info:',
    '  title: tenant-fixture',
    '  version: 1.0.0',
    `  description: "${pad}"`,
    'paths:',
    '  /api/projects/{projectId}:',
    '    get:',
    '      parameters:',
    '        - name: projectId',
    '          in: path',
    '          required: true',
    '          schema: { type: string }',
    '      responses: { "200": { description: ok } }',
    '    delete:',
    '      parameters:',
    '        - name: projectId',
    '          in: path',
    '          required: true',
    '          schema: { type: string }',
    '      responses: { "204": { description: gone } }',
    '  /api/invoices:',
    '    get:',
    '      responses: { "200": { description: ok } }',
    '',
  ].join('\n')
}

function withRepo(spec: string, fn: (reposDir: string) => Promise<void>): Promise<void> {
  const reposDir = mkdtempSync(join(tmpdir(), 'kovo-code-routes-oversize-'))
  const repo = join(reposDir, 'acme', 'tenant-api')
  mkdirSync(repo, { recursive: true })
  writeFileSync(join(repo, 'openapi.yaml'), spec)
  return fn(reposDir).finally(() => rmSync(reposDir, { recursive: true, force: true }))
}

function endpointKeys(delta: ReturnType<typeof extractCodeRoutesDelta>): string[] {
  return delta.endpoints.map(e => `${e.method} ${e.routeTemplate}`).sort()
}

/** Every `(reposDir, staticSnapshot)` combination `resolveStaticSnapshot` turns into a Phase-0 snapshot. */
type Phase0RepoConfig = 'repos-dir' | 'repos-dir+snapshot' | 'snapshot-only'
const CONFIGS: readonly Phase0RepoConfig[] = ['repos-dir', 'repos-dir+snapshot', 'snapshot-only']

/** Run Phase-0 end to end and return the persisted repo-declared endpoints + the `phase0.surface_fold` spi count. */
async function phase0RepoEndpoints(
  t: TestContext,
  reposDir: string,
  config: Phase0RepoConfig,
): Promise<{ keys: string[]; spiEndpoints: number }> {
  const { storage } = makeStore(t, 'kovo-code-routes-phase0-')
  const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], budgetRequests: 100 })
  t.after(() => runAllRunDisposers(setup.runId))
  const snapshot =
    config === 'repos-dir'
      ? undefined
      : getOrBuildStaticWorkspaceSnapshot(reposDir, undefined, PHASE0_SNAPSHOT_OPTIONS)
  await runPhase0Recon({
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 0,
    origins: [ORIGIN],
    budgetRequests: 100,
    reposDir: config === 'snapshot-only' ? undefined : reposDir,
    ...(snapshot ? { staticSnapshot: snapshot } : {}),
    personas: [],
    browser: null,
    assignmentId: `asg-oversize-${config}`,
    onExchange: () => assert.fail('Tier-0 Phase-0 never issues live requests'),
    broker: new RequestBroker({ rejectUnauthorized: false }),
    grant: makeLabGrant(ORIGIN, { tier: 0 }),
    signal: AbortSignal.timeout(4_000),
  })
  const fold = storage
    .eventsAfter(setup.runId, 0, 5_000)
    .find(e => e.kind === 'phase0.surface_fold')
  const detail = (typeof fold?.detail === 'string' ? JSON.parse(fold.detail) : fold?.detail) as
    | { spi: { endpoints: number } }
    | undefined
  const keys = storage
    .listEndpoints(setup.runId, { origin: ORIGIN })
    .filter(e => e.source === 'repo_ast')
    .map(e => `${e.method} ${e.pathTemplate}`)
    .sort()
  return { keys, spiEndpoints: detail?.spi.endpoints ?? -1 }
}

const rootKeys = (reposDir: string): string[] =>
  endpointKeys(extractCodeRoutesDelta({ root: reposDir }, [ORIGIN], new AbortController().signal))

test('clean twin: a small OpenAPI document persists identical endpoints in every Phase-0 repo configuration', async t => {
  await withRepo(openApiYaml(1024), async reposDir => {
    assert.deepEqual(rootKeys(reposDir), [
      'DELETE /api/projects/:id',
      'GET /api/invoices',
      'GET /api/projects/:id',
    ])
    for (const config of CONFIGS) {
      const { keys, spiEndpoints } = await phase0RepoEndpoints(t, reposDir, config)
      assert.deepEqual(keys, rootKeys(reposDir), config)
      assert.equal(spiEndpoints, 3, config)
    }
  })
})

test('a 300 KiB OpenAPI document is not silently dropped on any Phase-0 snapshot configuration', async t => {
  const spec = openApiYaml(300 * 1024)
  assert.ok(
    Buffer.byteLength(spec) > DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
    'fixture exceeds the snapshot per-file default',
  )
  await withRepo(spec, async reposDir => {
    const snapshot = getOrBuildStaticWorkspaceSnapshot(reposDir, undefined, PHASE0_SNAPSHOT_OPTIONS)
    // Precondition: the snapshot cache excludes the document, while the repo-root walk admits it.
    assert.ok(
      ![...snapshot.sourceByPath.keys()].some(p => p.endsWith('openapi.yaml')),
      'snapshot cache excludes the spec',
    )
    assert.equal(rootKeys(reposDir).length, 3, 'repo-root walk extracts the declared operations')
    for (const config of CONFIGS) {
      const { keys, spiEndpoints } = await phase0RepoEndpoints(t, reposDir, config)
      assert.deepEqual(keys, rootKeys(reposDir), `${config}: persisted repo-declared endpoints`)
      assert.equal(spiEndpoints, 3, `${config}: phase0.surface_fold spi.endpoints`)
    }
  })
})

test('black-box run (no repos dir, no snapshot) persists no repo-declared endpoints', async t => {
  const { storage } = makeStore(t, 'kovo-code-routes-blackbox-')
  const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], budgetRequests: 100 })
  t.after(() => runAllRunDisposers(setup.runId))
  await runPhase0Recon({
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 0,
    origins: [ORIGIN],
    budgetRequests: 100,
    reposDir: undefined,
    personas: [],
    browser: null,
    assignmentId: 'asg-oversize-blackbox',
    onExchange: () => assert.fail('Tier-0 Phase-0 never issues live requests'),
    broker: new RequestBroker({ rejectUnauthorized: false }),
    grant: makeLabGrant(ORIGIN, { tier: 0 }),
    signal: AbortSignal.timeout(4_000),
  })
  assert.deepEqual(
    storage.listEndpoints(setup.runId, { origin: ORIGIN }).filter(e => e.source === 'repo_ast'),
    [],
  )
})
