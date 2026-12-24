/**
 * Invariant numeric mount prefixes (`/1/api/items`, `/app/2/users/42`): the one numeric segment every observed route
 * runs through stays concrete in mount prefixes and route shapes; segments that vary, or name a record, fold to `{id}`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { normalizeRouteShape } from '../src/server/core/coverage/obligation-priority.ts'
import {
  inferObservedLiveMountPrefixes,
  type MountPrefixEvidence,
} from '../src/server/core/url/mount-prefix.ts'
import { buildMountedSpecProbePlan } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { bootMountEvidenceOf } from '../src/server/engine/coding-swarm/boot-mount-evidence.ts'

const live = (...paths: string[]): MountPrefixEvidence[] =>
  paths.map(path => ({ kind: 'live_shape', path }))
const infer = (...paths: string[]): string[] => inferObservedLiveMountPrefixes(live(...paths))

describe('normalizeRouteShape under a numeric mount', () => {
  it('keeps the mount concrete and folds every record id after it', () => {
    assert.equal(normalizeRouteShape('/1/api/items/42', ['1']), '/1/api/items/{id}')
    assert.equal(normalizeRouteShape('/app/2/users/2', ['app', '2']), '/app/2/users/{id}')
  })

  it('reads a placeholder at the mount slot as the mount, in any syntax', () => {
    for (const slot of [':id', '{id}', '%7Bid%7D', '[id]'])
      assert.equal(normalizeRouteShape(`/app/${slot}/users/:id`, ['app', '2']), '/app/2/users/{id}')
  })

  it('folds as before without a mount, or outside it', () => {
    assert.equal(normalizeRouteShape('/1/api/items/42'), '/{id}/api/items/{id}')
    assert.equal(normalizeRouteShape('/3/api/items', ['1']), '/{id}/api/items')
    assert.equal(normalizeRouteShape('/users/2/notes', ['app', '2']), '/users/{id}/notes')
    assert.equal(normalizeRouteShape('/app', ['app', '2']), '/app')
  })
})

describe('numeric mount inference', () => {
  it('keeps an invariant leading number, at the root or below a literal', () => {
    assert.deepEqual(infer('/1/api/items', '/1/api/users/42', '/1/api/orders', '/login'), [
      '/1/api',
    ])
    assert.deepEqual(infer('/app/2/users/42', '/app/2/items', '/app/2/orders/7'), ['/app/2'])
  })

  it('accepts the landing directory of the mount, also beside its folded template', () => {
    assert.deepEqual(infer('/lang/123/', '/lang/123/a', '/lang/123/b', '/lang/123/c'), [
      '/lang/123',
    ])
    assert.deepEqual(infer('/1/', '/:id', '/1/a', '/1/b', '/1/c'), ['/1'])
  })

  it('never keeps a number that varies across the observed routes', () => {
    assert.deepEqual(infer('/1/a', '/1/b', '/1/c', '/2/a'), [])
    assert.deepEqual(infer('/users/1/a', '/users/1/b', '/users/1/c', '/users/2/a'), ['/users'])
  })

  it('never keeps a record id: a leaf, an observed collection, or a sibling route proves one', () => {
    const nested = ['/items/17/notes', '/items/17/tags', '/items/17/files']
    assert.deepEqual(infer(...nested, '/items/17'), ['/items'])
    assert.deepEqual(infer(...nested, '/items/:id'), ['/items'])
    assert.deepEqual(infer(...nested, '/items'), ['/items'])
    assert.deepEqual(infer(...nested, '/items/recent'), ['/items'])
  })

  it('folds a record id under the mount even when only one record was observed', () => {
    assert.deepEqual(infer('/1/users/42/a', '/1/users/42/b', '/1/users/42/c'), ['/1/users'])
  })

  it('needs a dominant share of the live shapes, and only numbers qualify', () => {
    assert.deepEqual(infer('/1/a', '/1/b'), [])
    assert.deepEqual(infer('/1/a', '/1/b', '/1/c', '/p', '/q', '/r'), [])
    const uuid = '3f2b8c1e-0d4a-4c6b-9e2f-1a2b3c4d5e6f'
    assert.deepEqual(infer(`/${uuid}/a`, `/${uuid}/b`, `/${uuid}/c`), [])
  })

  it('reads every other evidence kind under the live mount, and only that mount', () => {
    const routes = live('/lang/123/a', '/lang/123/b', '/lang/123/c')
    const withEvidence = (e: MountPrefixEvidence) =>
      inferObservedLiveMountPrefixes([...routes, e]).filter(p => p !== '/lang/123')
    assert.deepEqual(withEvidence({ kind: 'auth_path', path: '/lang/123/auth/login' }), [
      '/lang/123/auth',
    ])
    assert.deepEqual(withEvidence({ kind: 'root_redirect', path: '/lang/123/home' }), [])
    assert.deepEqual(withEvidence({ kind: 'target_path', path: '/lang/123/' }), [])
    assert.deepEqual(withEvidence({ kind: 'health_path', path: '/lang/123/ops/health' }), [
      '/lang/123/ops',
    ])
    assert.deepEqual(withEvidence({ kind: 'auth_path', path: '/lang/9/auth/login' }), [])
  })
})

describe('boot evidence to spec probes', () => {
  it('probes the spec under the concrete mount when the vault also lists folded templates', () => {
    const routes = ['/lang/123/items/42', '/lang/123/users', '/lang/123/orders']
    const templates = ['/lang/:id/items/:id', '/lang/:id/users', '/lang/:id/orders']
    const evidence = bootMountEvidenceOf({
      target: 'http://127.0.0.1:9/',
      vault: {
        listTemplates: () => 
          templates.map(pathTemplate => ({ method: 'GET', pathTemplate, provenance: 'captured' })),
        listConcreteGets: () =>
          routes.map((pathAndQuery, i) => ({
            method: 'GET',
            origin: 'http://127.0.0.1:9',
            pathAndQuery,
            pathTemplate: templates[i]!,
          })),
      },
      ok2xxOps: [],
      healthPath: null,
    })
    const prefixes = inferObservedLiveMountPrefixes(evidence)
    assert.deepEqual(prefixes, ['/lang/123'])
    assert.ok(buildMountedSpecProbePlan(prefixes).directPaths.includes('/lang/123/openapi.json'))
  })
})
