import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  detectOperationProtocol,
  extractRouteFamily,
  wireTemplateIdentity,
} from '../src/server/core/coverage/obligation-priority.ts'
import type { RuntimeWireTemplate } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  isAnonymousPersona,
  isOperationKey,
  toAuthenticatedPersona,
  toOperationKey,
  toRouteFamilyKey,
  type AuthenticatedPersona,
  type OperationKey,
  type OperationProtocol,
  type RouteFamilyKey,
} from '../src/server/core/ports/surface-types.ts'
import {
  attributeCanaryMints,
  type ProveCanaryMint,
} from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

const needsPersona = (p: AuthenticatedPersona): string => p
const needsFamily = (f: RouteFamilyKey): string => f
const needsKey = (k: OperationKey): string => k

describe('AuthenticatedPersona boundary (fail-closed)', () => {
  test('rejects every unauthenticated / blank persona id', () => {
    const rejected = [
      'anonymous',
      'anon',
      'public',
      'unauthenticated',
      'guest',
      '',
      '   ',
      'ANONYMOUS',
      ' Anon ',
    ]
    for (const name of [...rejected, null, undefined]) {
      assert.equal(toAuthenticatedPersona(name), null, String(name))
      assert.equal(isAnonymousPersona(name), true, String(name))
    }
  })

  test('accepts named tenant personas unchanged', () => {
    for (const name of ['org_a_owner', 'org_b_member']) {
      const p = toAuthenticatedPersona(name)
      assert.equal(p, name)
      assert.equal(isAnonymousPersona(name), false)
      if (p !== null) assert.equal(needsPersona(p), name)
    }
  })

  test('a raw string never reaches an authenticated or route-family slot without the guard', () => {
    const raw: string = 'org_a_owner'
    // @ts-expect-error raw string is not an AuthenticatedPersona
    needsPersona(raw)
    // @ts-expect-error raw string is not a RouteFamilyKey
    needsFamily('/api/items')
    // @ts-expect-error raw string is not an OperationKey
    needsKey('GET /api/items')
    assert.equal(needsFamily(toRouteFamilyKey('/api/items')), '/api/items')
    assert.equal(needsKey(toOperationKey('GET /api/items')), 'GET /api/items')
  })

  test('canary mint attribution refuses an anonymous sender even when flagged authenticated', () => {
    const canaries: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'c1' }]
    const sender = { authenticated: true, tenant: 'org_a', exchangeId: 'x1', seq: 1 }
    attributeCanaryMints(canaries, ['h1'], { ...sender, persona: 'public' })
    assert.equal(canaries[0]!.ownerPersona, undefined)
    attributeCanaryMints(canaries, ['h1'], { ...sender, persona: 'org_a_owner' })
    assert.equal(canaries[0]!.ownerPersona, 'org_a_owner')
  })
})

describe('OperationKey / RouteFamilyKey / OperationProtocol', () => {
  test('toOperationKey and toRouteFamilyKey fail closed on malformed input', () => {
    assert.equal(isOperationKey('POST /page#next-action:abc'), true)
    assert.equal(isOperationKey('/no-method'), false)
    assert.equal(isOperationKey(42), false)
    assert.throws(() => toOperationKey('GET\n/x'), TypeError)
    assert.throws(() => toRouteFamilyKey('api/items'), TypeError)
  })

  test('detectOperationProtocol returns OperationProtocol (Server Action never misparsed as rest)', () => {
    const p: OperationProtocol = detectOperationProtocol('/page#next-action:abc123')
    assert.equal(p, 'next-action')
    assert.equal(detectOperationProtocol('/graphql'), 'graphql')
    assert.equal(detectOperationProtocol('/api/items/[id]'), 'rest')
  })

  test('extractRouteFamily returns RouteFamilyKey assignable to string', () => {
    const fam: RouteFamilyKey = extractRouteFamily('/api/items/[itemId]')
    const asString: string = fam
    assert.equal(asString, '/api/items')
    assert.equal(needsFamily(extractRouteFamily('/page#next-action:abc')), '/page#next-action')
  })

  test('wireTemplateIdentity mints an OperationKey and RuntimeWireTemplate accepts an attested protocol', () => {
    const t: RuntimeWireTemplate = {
      method: 'post',
      pathTemplate: '/page#next-action:abc',
      protocol: 'next-action',
    }
    const key: OperationKey = wireTemplateIdentity(t)
    assert.equal(key, 'POST /page#next-action:abc')
    assert.equal(isOperationKey(key), true)
    assert.equal(t.protocol, detectOperationProtocol(t.pathTemplate, t.opId))
  })
})
