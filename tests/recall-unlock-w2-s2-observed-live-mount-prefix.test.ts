/**
 * RECALL-UNLOCK W2-2 (Rung 1, hermetic, `$0`, < 5s): observed live base-path / mount-prefix discovery on spec-less
 * mounted apps, over the REAL primitives (synthetic `app-a` names only):
 *
 *   (a) `inferObservedLiveMountPrefixes`: a pure literal-segment prefix tree: the dominant leading literal run of the
 *       live shapes (`>= 3` distinct shapes and `>= 60%`) and each auth pathname's directory with `>= 2` literal
 *       segments before its leaf (`/ctx/api/v1/auth` -> `/ctx/api/v1`);
 *   (b) `resolvePersonaAuthPaths`: attested persona auth URLs reduce to in-scope pathnames (query / fragment stripped);
 *   (c) the Root `[orientation card]` surfaces `Observed live base prefix(es): ...` whether or not a spec declared
 *       routes, and `SwarmRouteLedger.probeCoverage` (`route-coverage.json`) lists the live and the `404`-only routes
 *       as sent, with no inferred prefix.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { inferObservedLiveMountPrefixes } from '../src/server/engine/coding-swarm/route-mount-prefix.ts'
import { resolvePersonaAuthPaths } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { buildRootOrientationCard } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-w2s2-'))
  dirs.push(d)
  return d
}

const live = (path: string) => ({ kind: 'live_shape' as const, path })
const auth = (path: string) => ({ kind: 'auth_path' as const, path })

describe('inferObservedLiveMountPrefixes: literal-segment prefix tree', () => {
  test('an auth leaf directory with >= 2 literal segments is a base prefix', () => {
    assert.deepEqual(inferObservedLiveMountPrefixes([auth('/ctx/api/v1/auth')]), ['/ctx/api/v1'])
    assert.deepEqual(inferObservedLiveMountPrefixes([auth('/ctx/login')]), [])
    assert.deepEqual(inferObservedLiveMountPrefixes([auth('/ctx/api/v1/auth?next=/x#f')]), [
      '/ctx/api/v1',
    ])
  })

  test('a dominant >= 3-shape, >= 60% live run is the longest leading literal run', () => {
    const shapes = [
      '/ctx/api/v1/items',
      '/ctx/api/v1/items/{id}',
      '/ctx/api/v1/orders/:orderId',
      '/ctx/api/v1/users',
      '/health',
    ]
    assert.deepEqual(inferObservedLiveMountPrefixes(shapes.map(live)), ['/ctx/api/v1'])
    // Two shapes, or a 50% share, are never a dominant run.
    assert.deepEqual(inferObservedLiveMountPrefixes(shapes.slice(0, 2).map(live)), [])
    const split = ['/a/x/one', '/a/x/two', '/a/x/three', '/b/y/one', '/b/y/two', '/b/y/three']
    assert.deepEqual(inferObservedLiveMountPrefixes(split.map(live)), [])
    // An `{id}` segment ends the run; cross-origin paths never count.
    const ids = ['/t/{id}/a/one', '/t/{id}/a/two', '/t/{id}/a/three', 'http://x.test/q/r']
    assert.deepEqual(inferObservedLiveMountPrefixes(ids.map(live)), ['/t'])
  })

  test('live and auth prefixes join deduplicated, live first', () => {
    const got = inferObservedLiveMountPrefixes([
      ...['/ctx/api/v1/a', '/ctx/api/v1/b', '/ctx/api/v1/c'].map(live),
      auth('/ctx/api/v1/session'),
      auth('/ctx/sso/oidc/start'),
    ])
    assert.deepEqual(got, ['/ctx/api/v1', '/ctx/sso/oidc'])
  })
})

describe('resolvePersonaAuthPaths: non-secret in-scope pathnames only', () => {
  test('query strings, fragments and out-of-scope origins never leak', () => {
    const personas = new Map([
      [
        'alice',
        {
          loginConfig: {
            loginUrl: 'http://app-a.test/ctx/api/v1/auth/login?token=s3cr3t#frag',
            verifyPath: '/ctx/api/v1/me?session=abc',
          },
          livenessCalibration: { url: 'http://other.test/ctx/private/me?k=v' },
        },
      ],
    ])
    const seam = { swarmRuntime: { personas } } as unknown as V9Option7ExecutionSeam
    const paths = resolvePersonaAuthPaths(seam, ['http://app-a.test'])
    assert.deepEqual(paths, ['/ctx/api/v1/auth/login', '/ctx/api/v1/me'])
    assert.ok(!JSON.stringify(paths).includes('s3cr3t'))
    assert.ok(!JSON.stringify(paths).includes('session'))
  })
})

describe('dynamic surfacing', () => {
  const card = (planeHostDir: string, authPaths: readonly string[], wire: readonly string[]) =>
    buildRootOrientationCard({
      whitebox: false,
      planeHostDir,
      observed: [],
      bootEvidence: wire.map(live),
      authPaths,
      floorSummary: 'floor ok',
      personas: [],
      maxBytes: 8_000,
    }).text

  test('Root card names observed base prefixes with and without declared routes', () => {
    const empty = tmp()
    const text = card(empty, ['/ctx/api/v1/auth/login'], [])
    assert.match(text, /Observed live base prefix\(es\): \/ctx\/api\/v1\/auth/)
    assert.equal(card(empty, [], []).includes('Observed live base prefix'), false)
    const wire = ['/ctx/api/v1/a', '/ctx/api/v1/b', '/ctx/api/v1/c']
    assert.match(card(empty, [], wire), /Observed live base prefix\(es\): \/ctx\/api\/v1$/m)
    const declared = tmp()
    writeFileSync(
      join(declared, 'openapi-routes.jsonl'),
      `${JSON.stringify({ method: 'GET', pathTemplate: '/a' })}\n`,
    )
    const both = card(declared, ['/ctx/api/v1/auth/login'], wire)
    assert.match(both, /^Observed live base prefix\(es\): \/ctx\/api\/v1, \/ctx\/api\/v1\/auth$/m)
    assert.match(both, /declared_routes=1 /)
  })

  test('route-coverage lists live and 404-only routes as sent, never an inferred prefix', () => {
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
      onAnomaly: () => {},
    })
    let seq = 0
    const ex = (path: string, status: number): ExploreScriptExchange => ({
      exchangeId: `e${(seq += 1)}`,
      persona: 'alice',
      method: 'GET',
      path,
      status,
      bytes: 2,
      preview: '{}',
      bodyDigest: `sha256:${seq}`,
      foreignCanaryHits: [],
    })
    const plane = tmp()
    const fold = (exchanges: ExploreScriptExchange[], roundId: string) =>
      ledger.foldExplore({ workerId: 'w1', roundId, exchanges, personaCount: 1, plane })
    fold([ex('/ctx/api/v1/items', 200), ex('/api/v1/orders', 404)], 'r1')
    fold([ex('/ctx/api/v1/users', 403), ex('/ctx/api/v1/orders', 302), ex('/api/v1/x', 404)], 'r2')
    const cov = ledger.probeCoverage()
    // A folded exchange no hop tap saw proves no concrete path; a refusal is no live route.
    assert.deepEqual(cov.liveRoutes, [
      { op: 'GET /ctx/api/v1/items', statuses: [200], liveExemplar: null },
      { op: 'GET /ctx/api/v1/orders', statuses: [302], liveExemplar: null },
    ])
    assert.deepEqual(cov.notFoundOnlyRoutes, [
      { op: 'GET /api/v1/orders', strata: ['tenant=t1,role=member'] },
      { op: 'GET /api/v1/x', strata: ['tenant=t1,role=member'] },
    ])
    assert.deepEqual(Object.keys(cov).sort(), [
      'liveRoutes',
      'notFoundOnlyRoutes',
      'unprobedRoutes',
      'unprobedRoutesByOrigin',
    ])
  })
})
