/**
 * `core/scope/policy.ts` is a facade over cohesive `policy-*.ts` sub-modules. This suite locks the
 * facade's public surface (same runtime export names, same function identities as the owning
 * sub-module) and smoke-checks the decisions that cross module seams (method-override carriers,
 * GraphQL read-only exception, signed manifests) so the split stays behavior-preserving.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import * as policy from '../src/server/core/scope/policy.ts'
import * as graphql from '../src/server/core/scope/policy-graphql.ts'
import * as manifest from '../src/server/core/scope/policy-manifest.ts'
import * as methodOverride from '../src/server/core/scope/policy-method-override.ts'
import * as origins from '../src/server/core/scope/policy-origins.ts'
import * as requestGuards from '../src/server/core/scope/policy-request-guards.ts'
import * as strictJson from '../src/server/core/scope/policy-strict-json.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'

const FACADE_RUNTIME_EXPORTS = [
  'HOST_INJECTED_TENANT_HEADERS',
  'MAX_OVERRIDE_BODY_SCAN_CHARS',
  'METHOD_OVERRIDE_HEADERS',
  'TENANT_TAG_PREFIX',
  'canonicalJson',
  'canonicalPathAndQuery',
  'classifyApqTier1Negotiation',
  'defaultEnvironmentMode',
  'detectMethodOverride',
  'environmentModes',
  'evaluateBrowserScopeRequest',
  'evaluateReadOnlyPrivilegedGuard',
  'evaluateScopeRequest',
  'evaluateSignedScopeRequest',
  'hasUnsafeAdmissionPath',
  'isAuthTokenExchangeRequest',
  'isProvenanceOriginAllowed',
  'isReadOnlyHttpMethod',
  'isRouteDenylisted',
  'isVerifiedReadOnlyGraphqlQuery',
  'matchesConfirmedGraphqlEndpoint',
  'normalizeScopeOrigin',
  'originRoleFor',
  'originRoles',
  'parseStrictJsonObject',
  'provenanceOriginsFor',
  'requestCarriesTenantTag',
  'routePatternForPath',
  'signScopeManifest',
  'tenantTagForRun',
  'verifyScopeManifest',
]

const ORIGIN = 'https://app.example.test'
const prodPolicy: ScopePolicy = { mode: 'prod_readonly', targetOrigins: [ORIGIN] }

describe('scope policy module split', () => {
  test('facade exposes exactly the pre-split runtime surface', () => {
    assert.deepEqual(Object.keys(policy).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
  })

  test('facade re-exports share identity with the owning sub-module', () => {
    const owners: Array<[string, Record<string, unknown>]> = [
      ['policy-origins', origins],
      ['policy-method-override', methodOverride],
      ['policy-graphql', graphql],
      ['policy-request-guards', requestGuards],
      ['policy-manifest', manifest],
      ['policy-strict-json', strictJson],
    ]
    const facade = policy as Record<string, unknown>
    let checked = 0
    for (const [label, mod] of owners) {
      for (const name of Object.keys(mod)) {
        if (!(name in facade)) continue
        assert.strictEqual(
          facade[name],
          mod[name],
          `${label}.${name} must be re-exported by reference`,
        )
        checked += 1
      }
    }
    assert.ok(checked >= 25, `expected most of the surface to live in sub-modules, got ${checked}`)
  })

  test('method-override carriers still drive the read-only scope decision', () => {
    const base = { origin: ORIGIN, pathAndQuery: '/api/items/1' }
    assert.equal(policy.evaluateScopeRequest(prodPolicy, { ...base, method: 'GET' }).allowed, true)
    const overridden = policy.evaluateScopeRequest(prodPolicy, {
      ...base,
      method: 'GET',
      headers: { 'X-HTTP-Method-Override': 'PATCH' },
    })
    assert.equal(overridden.allowed, false)
    assert.equal(overridden.code, 'readonly_environment')
    assert.equal(
      policy.detectMethodOverride({ method: 'POST', pathAndQuery: '/x?_method=put' })
        .effectiveMethod,
      'PUT',
    )
  })

  test('GraphQL read-only exception crosses the strict-JSON and tokenizer seams', () => {
    const read = JSON.stringify({ query: 'query Viewer { viewer { id } }' })
    const write = JSON.stringify({ query: 'mutation Rename { rename(id: 1) { id } }' })
    const options = { confirmedEndpoints: ['/graphql'] }
    assert.equal(policy.isVerifiedReadOnlyGraphqlQuery('/graphql', read, undefined, options), true)
    assert.equal(
      policy.isVerifiedReadOnlyGraphqlQuery('/graphql', write, undefined, options),
      false,
    )
    const decision = policy.evaluateScopeRequest(
      { ...prodPolicy, confirmedGraphqlEndpoints: ['/graphql'] },
      { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', body: read },
    )
    assert.equal(decision.allowed, true)
  })

  test('signed manifests round-trip through the facade signer and manifest verifier', () => {
    const payload = {
      version: 1 as const,
      manifestId: 'm-1',
      tenantId: 't-1',
      issuedAt: new Date(Date.now() - 1_000).toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      policy: prodPolicy,
    }
    const signed = policy.signScopeManifest(payload, {
      algorithm: 'hmac-sha256',
      secret: 'canary-secret',
    })
    const verified = policy.verifyScopeManifest(signed, { secret: 'canary-secret' })
    assert.equal(verified.valid, true)
    const tampered = { ...signed, payload: { ...payload, tenantId: 't-2' } }
    assert.equal(policy.verifyScopeManifest(tampered, { secret: 'canary-secret' }).valid, false)
    const request = { origin: ORIGIN, method: 'GET', pathAndQuery: '/' }
    const allowed = policy.evaluateSignedScopeRequest(signed, { secret: 'canary-secret' }, request)
    assert.equal(allowed.allowed, true)
  })

  test('derived staging excludes the whole body from tenant-tag proof (no field-name list)', () => {
    const tag = policy.tenantTagForRun('run-body-proof')
    const staging: ScopePolicy = {
      mode: 'staging_isolated',
      targetOrigins: [ORIGIN],
      tenantTag: tag,
      runId: 'run-body-proof',
    }
    for (const body of [
      JSON.stringify({ tenant_ref: `${tag}x` }),
      JSON.stringify({ name: `${tag}x` }),
      `owner_code=${tag}x`,
    ]) {
      const request = { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items', body }
      assert.equal(policy.requestCarriesTenantTag(request, tag), true)
      assert.equal(
        policy.requestCarriesTenantTag(request, tag, { ignoreHostInjected: true }),
        false,
      )
      assert.equal(policy.evaluateScopeRequest(staging, request).allowed, true)
      const derived = policy.evaluateScopeRequest(
        { ...staging, derivedEnvironmentMode: true },
        request,
      )
      assert.equal(derived.code, 'staging_untagged_mutation')
    }
    const pathTagged = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: `/api/items/${tag}x`,
      body: '{}',
    }
    const derived = policy.evaluateScopeRequest(
      { ...staging, derivedEnvironmentMode: true },
      pathTagged,
    )
    assert.equal(derived.allowed, true)
  })

  test('query and form _method carriers share one scanner, including %26-smuggled pairs', () => {
    const query = policy.detectMethodOverride({
      method: 'GET',
      pathAndQuery: '/items?a=1%26_method=DELETE',
    })
    assert.deepEqual([query.effectiveMethod, query.carriers], ['DELETE', ['query:_method']])
    const plainQuery = policy.detectMethodOverride({
      method: 'GET',
      pathAndQuery: '/i?%5Fmethod=put',
    })
    assert.equal(plainQuery.effectiveMethod, 'PUT')
    const form = policy.detectMethodOverride({
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'a=1%26_method=PATCH',
    })
    assert.deepEqual([form.effectiveMethod, form.carriers], ['PATCH', ['form:_method']])
    const clean = policy.detectMethodOverride({ method: 'GET', pathAndQuery: '/i?a=%26b' })
    assert.equal(clean.hasOverride, false)
  })

  test('isReadOnlyHttpMethod: bodiless reads plus body-free OPTIONS only', () => {
    assert.equal(policy.isReadOnlyHttpMethod('get'), true)
    assert.equal(policy.isReadOnlyHttpMethod('HEAD', 'x'), true)
    assert.equal(policy.isReadOnlyHttpMethod('options', ''), true)
    assert.equal(policy.isReadOnlyHttpMethod('OPTIONS', '{}'), false)
    for (const m of ['TRACE', 'QUERY', 'POST', ''])
      assert.equal(policy.isReadOnlyHttpMethod(m), false)
  })

  test('confirmed GraphQL endpoints compare by one pathname key (case, query, trailing slash)', () => {
    const confirmed = ['/GraphQL/', 'https://app.example.test/api/gql?x=1']
    assert.equal(policy.matchesConfirmedGraphqlEndpoint('/graphql?op=1', confirmed), true)
    assert.equal(policy.matchesConfirmedGraphqlEndpoint('/api/gql/', confirmed, ORIGIN), true)
    assert.equal(
      policy.matchesConfirmedGraphqlEndpoint('/api/gql', confirmed, 'https://other.test'),
      false,
    )
    assert.equal(policy.matchesConfirmedGraphqlEndpoint('/graphql2', confirmed), false)
  })
})
