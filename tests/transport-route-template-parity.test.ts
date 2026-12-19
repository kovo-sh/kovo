/**
 * c75 M3: the broker's `(origin, routeTemplate)` circuit key delegates to the canonical core
 * `normalizeRouteTemplate` (case-folded), rendering every collapsed dynamic segment as `*`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  routeScopeForHop,
  routeTemplateForPath,
} from '../src/server/boundary/transport/broker-types.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'

test('routeTemplateForPath collapses dynamic segments to `*` and keeps literal routes', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['/o/ord-8f3a9c21', '/o/*'],
    ['/k/[redacted:jwt]', '/k/*'],
    ['/api/long-route-name-v1', '/api/long-route-name-v1'],
    ['/v2/x', '/v2/x'],
    ['/users/42/Orders/550e8400-e29b-41d4-a716-446655440000', '/users/*/orders/*'],
    ['/v2/rate-alpha', '/v2/rate-alpha'],
  ]
  for (const [input, expected] of cases) assert.equal(routeTemplateForPath(input), expected, input)
})

test('routeTemplateForPath edge cases: root, empty, query string, fragment, trailing and doubled slashes', () => {
  assert.equal(routeTemplateForPath('/'), '/')
  assert.equal(routeTemplateForPath(''), '/')
  assert.equal(routeTemplateForPath('/?page=2'), '/')
  assert.equal(routeTemplateForPath('/items/123?sort=asc#top'), '/items/*')
  assert.equal(routeTemplateForPath('/items/'), '/items')
  assert.equal(routeTemplateForPath('//items//123'), '/items/*')
})

test('routeTemplateForPath maps only whole `:id` segments; literal segments containing `:id` survive', () => {
  assert.equal(routeTemplateForPath('/a/:orgId/b'), '/a/*/b')
  assert.equal(routeTemplateForPath('/ns/foo:identity'), '/ns/foo:identity')
})

test('routeTemplateForPath is the canonical template with `:id` rendered as `*` (no divergent grammar)', () => {
  for (const p of [
    '/o/ord-8f3a9c21',
    '/API/Users/abc_DEF12345',
    '/v2/rate-1',
    '/x/0123456789abcdef0123',
  ])
    assert.equal(
      routeTemplateForPath(p),
      normalizeRouteTemplate(p, { preserveCase: false }).replace(/(^|\/):id(?=\/|$)/g, '$1*'),
    )
})

test('routeScopeForHop carries the canonical template', () => {
  assert.deepEqual(routeScopeForHop('GET', '/o/ord-8f3a9c21', {}), {
    template: '/o/*',
    method: 'GET',
  })
})
