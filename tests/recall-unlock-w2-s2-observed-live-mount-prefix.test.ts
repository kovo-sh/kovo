/**
 * RECALL-UNLOCK W2-2 (Rung 1, hermetic, `$0`, < 5s): observed live base-path / mount-prefix discovery on spec-less
 * mounted apps, over the REAL primitives (synthetic `app-a` names only):
 *
 *   (a) `inferObservedLiveMountPrefixes`: a pure literal-segment prefix tree: the dominant leading literal run of the
 *       live shapes (`>= 3` distinct shapes and `>= 60%`) and each auth pathname's directory with `>= 2` literal
 *       segments before its leaf (`/ctx/api/v1/auth` -> `/ctx/api/v1`);
 *   (b) `RunSurfaceAdapter.coverage` (`route-coverage.json`) lists the live and the `404`-only routes as sent, with no
 *       inferred prefix.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { inferObservedLiveMountPrefixes } from '../src/server/core/url/mount-prefix.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { liveRoutes, sentRoutes } from './helpers/route-coverage.ts'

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

describe('dynamic surfacing', () => {
  test('route-coverage lists live and 404-only routes as sent, never an inferred prefix', () => {
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: 'http://app-a.test',
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true }],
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
    // A folded exchange no hop tap saw proves no concrete path; a refusal is no live route.
    assert.deepEqual(liveRoutes(ledger), [
      { op: 'GET /ctx/api/v1/items', statuses: [200], liveExemplar: null },
      { op: 'GET /ctx/api/v1/orders', statuses: [302], liveExemplar: null },
    ])
    assert.deepEqual(
      sentRoutes(ledger)
        .filter(r => r.sightings.every(s => s.status === 404))
        .map(r => r.op),
      ['GET /api/v1/orders', 'GET /api/v1/x'],
    )
    assert.deepEqual(Object.keys(ledger.coverage()), [
      'operations',
      'mounts',
      'unproved_source_routes',
      'unproved_cross_persona_2xx',
      'unproved_single_persona_2xx',
      'unproved_redirect_only',
      'unproved_delete_beside_collection_403',
      'partly_judged',
      'open_operations',
      'unsent_mutating_ops',
      'get_only_paths',
      'unsent_allowed_methods',
      'declared_spec_ops',
      'unplaced_graphql_operations',
      'unanchored_sibling_files',
      'unvisited_graph_dirs',
      'unvisited_graph_files',
      'source_dirs',
      'unread_handlers',
    ])
  })
})
