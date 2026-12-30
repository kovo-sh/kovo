/**
 * Wave A #2b/#4 runtime contracts: canonical `normalizeRouteTemplate` and per-call canary-marker disclosure. The
 * source pins (canonical import, no planner/oracle legacy literals, no hardcoded model copy) are
 * `scripts/static-invariants/wavea-route-template.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  assessAuthorizationImpact,
  hasForeignTenantOrOwnerDisclosure,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { parseSourceOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { matchesTemplate, resolveUniqueRouteTemplate } from '../src/server/core/url/route-shape.ts'
import { normalizeRouteTemplate, routeSegmentOf } from '../src/server/core/url/route-template.ts'
import { operationMatchesLeadRoute } from '../src/server/engine/coding-swarm/swarm-board.ts'

describe('Wave A #4: canonical normalizeRouteTemplate', () => {
  test('normalizes UUIDs, ULIDs, numeric IDs, hex/base64url tokens, prefixed IDs, and framework param templates', () => {
    assert.equal(normalizeRouteTemplate('/api/users/42'), '/api/users/:id')
    assert.equal(
      normalizeRouteTemplate('/api/orders/550e8400-e29b-41d4-a716-446655440000'),
      '/api/orders/:id',
    )
    assert.equal(
      normalizeRouteTemplate('/api/orders/01ARZ3NDEKTSV4RRFFQ69G5FAV'),
      '/api/orders/:id',
    )
    assert.equal(normalizeRouteTemplate('/api/items/507f1f77bcf86cd799439011'), '/api/items/:id')
    assert.equal(normalizeRouteTemplate('/api/tokens/eyJhbGciOiJIUzI1NiJ9_abc123'), '/api/tokens/:id')
    assert.equal(normalizeRouteTemplate('/api/users/usr_123'), '/api/users/:id')
    assert.equal(normalizeRouteTemplate('/api/invoices/inv_abc1'), '/api/invoices/:id')
    assert.equal(normalizeRouteTemplate('/api/invoices/inv_9a2f?expand=lines'), '/api/invoices/:id')
    assert.equal(normalizeRouteTemplate('/api/orders/ord-1001/items/itm_01'), '/api/orders/:id/items/:id')

    // Express / OpenAPI / Next.js / Django param templates
    assert.equal(normalizeRouteTemplate('/api/users/:userId'), '/api/users/:id')
    assert.equal(normalizeRouteTemplate('/api/users/{userId}'), '/api/users/:id')
    assert.equal(normalizeRouteTemplate('/api/users/[userId]'), '/api/users/:id')
    assert.equal(normalizeRouteTemplate('/api/docs/[...slug]'), '/api/docs/:id')
    assert.equal(normalizeRouteTemplate('/api/users/<int:user_id>'), '/api/users/:id')
    assert.equal(normalizeRouteTemplate('/api/users/<id>/'), '/api/users/:id')

    // Preserves named params when requested (discovery)
    assert.equal(
      normalizeRouteTemplate('/api/orgs/{orgId}/users/<int:user_id>', {
        preserveParamNames: true,
        collapseConcreteIds: false,
      }),
      '/api/orgs/:orgId/users/:user_id',
    )
    assert.equal(
      normalizeRouteTemplate('/api/orgs/:orgId/invoices/:invoiceId', { preserveColonParams: true, collapseConcreteIds: false }),
      '/api/orgs/:orgId/invoices/:invoiceId',
    )
    assert.equal(
      normalizeRouteTemplate('/api/items/<int:id>/view/', { preserveColonParams: true, collapseConcreteIds: false }),
      '/api/items/:id/view',
    )

    // Preserves static route words, versions, and protocol names
    assert.equal(normalizeRouteTemplate('/api/v1/user-profile'), '/api/v1/user-profile')
    assert.equal(normalizeRouteTemplate('/api/v2/reset-password'), '/api/v2/reset-password')
    assert.equal(normalizeRouteTemplate('/api/v1/oauth2/token'), '/api/v1/oauth2/token')
    assert.equal(normalizeRouteTemplate('/api/api-v2/health-check'), '/api/api-v2/health-check')
    assert.equal(normalizeRouteTemplate('/api/v1/user_feed'), '/api/v1/user_feed')
    assert.equal(normalizeRouteTemplate('/trpc/user.getById'), '/trpc/user.getById')
  })
})

describe('catch-all segments', () => {
  const DEEP = '/api/auth/callback/saml-idp'

  test('are told apart from one-segment parameters and literals', () => {
    const kinds = {
      literal: ['auth', '...slug', 'a*b'],
      param: ['[id]', '{id}', ':id', '<int:id>'],
      catch_all: ['[...slug]', '[[...slug]]', '%5B...slug%5D', ':slug+', ':slug*', '*', '*rest'],
    }
    for (const [kind, segments] of Object.entries(kinds))
      for (const s of segments) assert.equal(routeSegmentOf(s).kind, kind, s)
  })

  test('match every segment left, and nothing outside their own prefix', () => {
    assert.equal(matchesTemplate('/api/auth/[...nextauth]', DEEP), true)
    assert.equal(matchesTemplate('/api/auth/[...nextauth]', '/api/auth/session'), true)
    assert.equal(matchesTemplate('/api/auth/[...nextauth]', '/api/auth'), false)
    assert.equal(matchesTemplate('/api/auth/[[...nextauth]]', '/api/auth'), true)
    assert.equal(matchesTemplate('/api/auth/[...nextauth]', '/api/users/callback/saml-idp'), false)
    assert.equal(matchesTemplate('/api/auth/[id]', DEEP), false)
  })

  test('yield to a more exact declared route, whatever the order', () => {
    const routes = ['/api/[...rest]', '/api/[a]/[b]', '/api/auth/[...nextauth]', '/api/auth/[id]']
    for (const declared of [routes, routes.toReversed()])
      for (const [path, template] of [
        ['/api/auth/x', '/api/auth/[id]'],
        ['/api/orders/x', '/api/[a]/[b]'],
        [DEEP, '/api/auth/[...nextauth]'],
        ['/api/x/y/z', '/api/[...rest]'],
      ] as const) {
        const hit = resolveUniqueRouteTemplate(declared, path)
        assert.equal(hit.kind === 'unique' ? hit.template : hit.kind, template, path)
      }
  })

  test('a lead on the source spelling is about every path beneath it; its ledger template stays one key', () => {
    const route = parseSourceOperationKey('GET /api/auth/[...nextauth]')
    assert.equal(route, 'GET /api/auth/:nextauth+')
    const isAbout = (operationKey: string) =>
      operationMatchesLeadRoute({ origin: null, route }, { origin: null, operationKey })
    assert.equal(isAbout(`GET ${DEEP}`), true)
    assert.equal(isAbout('GET /api/users/callback/saml-idp'), false)
    assert.equal(parseSourceOperationKey(route), route)
    assert.equal(normalizeRouteTemplate('/api/auth/:nextauth+'), '/api/auth/:id')
  })
})

describe('Wave A #2b: oracle-invariants canary cleanup & generic marker matching', () => {
  test('per-call canary markers drive foreign-tenant disclosure and owner-bound checks', () => {
    const stepBase = (overrides: Partial<ImpactStep>): ImpactStep => ({
      id: 's1',
      arm: 'probe',
      method: 'GET',
      route: '/api/items',
      status: 200,
      actor: { handle: 'user_b', role: 'member', tenant: 'tenant_b', auth: 'cookie', sameSite: 'Lax' },
      ...overrides,
    })

    const marker = 'canary_tok_alpha_9911aa22'
    const canaryMarkers = [{ value: marker, tenant: 'tenant_a' }]
    const probe = stepBase({ json: { items: [{ id: '1', note: `ref=${marker}` }] } })
    assert.equal(hasForeignTenantOrOwnerDisclosure([probe], probe), false)
    assert.equal(hasForeignTenantOrOwnerDisclosure([probe], probe, null, canaryMarkers), true)

    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [probe],
      canaryMarkers,
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
  })
})
