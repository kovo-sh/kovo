import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  detectOperationProtocol,
  extractRouteFamily,
  wireTemplateIdentity,
} from '../src/server/core/coverage/obligation-priority.ts'
import {
  ANONYMOUS_PERSONA,
  isUnauthenticatedPersonaId,
} from '../src/server/core/auth/unauthenticated-persona.ts'
import type {
  AuthenticatedPersona,
  OperationKey,
  OperationProtocol,
  RouteFamilyKey,
} from '../src/server/core/ports/surface-types.ts'
import {
  canonicalPersonaId,
  toAuthenticatedPersona,
} from '../src/server/verify/coding-prove/persona-aliases.ts'
import {
  attributeCanaryMints,
  type ProveCanaryMint,
} from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

const needsPersona = (p: AuthenticatedPersona): string => p
const needsFamily = (f: RouteFamilyKey): string => f
const needsKey = (k: OperationKey): string => k

describe('AuthenticatedPersona boundary (fail-closed)', () => {
  test('refuses exactly the broker alias table (no label or case-folding inference) and blank ids', () => {
    for (const name of ['anonymous', 'anon', 'unauthenticated', '', null, undefined]) {
      assert.equal(toAuthenticatedPersona(name), null, String(name))
    }
    // Ids the broker sends with credentials stay authenticated: no role-word or case-folded guessing.
    for (const name of ['guest', 'public', 'Anon', 'ANONYMOUS', 'org_a_owner', 'org_b_member']) {
      const p = toAuthenticatedPersona(name)
      assert.equal(p, name)
      assert.equal(canonicalPersonaId(name), name, 'broker agrees the id is not unauthenticated')
      if (p !== null) assert.equal(needsPersona(p), name)
    }
  })

  test('isUnauthenticatedPersonaId is the normalized view of the one alias table (guest stays a persona)', () => {
    for (const id of [
      '',
      '  ',
      null,
      undefined,
      ' Anon ',
      'anonymous',
      'ANONYMOUS',
      'unauthenticated',
    ]) {
      assert.equal(isUnauthenticatedPersonaId(id), true, String(id))
    }
    for (const id of ['guest', 'public', 'org_a_owner', 'anon_user']) {
      assert.equal(isUnauthenticatedPersonaId(id), false, id)
    }
    for (const id of [
      'anon',
      'anonymous',
      'unauthenticated',
      'guest',
      'public',
      'org_a_owner',
      ' Anon ',
    ]) {
      const viaTable = canonicalPersonaId(id.trim().toLowerCase()) === ANONYMOUS_PERSONA
      assert.equal(isUnauthenticatedPersonaId(id), viaTable, id)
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
    assert.equal(needsFamily(extractRouteFamily('/api/items', undefined)), '/api/items')
    assert.equal(
      needsKey(wireTemplateIdentity({ method: 'get', pathTemplate: '/api/items' })),
      'GET /api/items',
    )
  })

  test('canary mint attribution refuses an anonymous sender even when flagged authenticated', () => {
    const canaries: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'c1' }]
    const settled = { kind: 'http', status: 201 } as const
    const sender = { authenticated: true, tenant: 'org_a', exchangeId: 'x1', seq: 1, settled }
    attributeCanaryMints(canaries, ['h1'], { ...sender, persona: 'anon' })
    assert.equal(canaries[0]!.ownerPersona, undefined)
    attributeCanaryMints(canaries, ['h1'], { ...sender, persona: 'org_a_owner' })
    assert.equal(canaries[0]!.ownerPersona, 'org_a_owner')
  })
})

describe('OperationKey / RouteFamilyKey / OperationProtocol', () => {
  test('wireTemplateIdentity fails closed on a malformed key instead of branding it', () => {
    assert.throws(() => wireTemplateIdentity({ method: '', pathTemplate: '/x' }), TypeError)
    assert.throws(() => wireTemplateIdentity({ method: 'GET', pathTemplate: '/x\n/y' }), TypeError)
  })

  test('detectOperationProtocol returns OperationProtocol (Server Action never misparsed as rest)', () => {
    const p: OperationProtocol = detectOperationProtocol('/page#next-action:abc123')
    assert.equal(p, 'next-action')
    assert.equal(detectOperationProtocol('/graphql', 'gql:query:items'), 'graphql')
    assert.equal(detectOperationProtocol('/graphql'), 'rest')
    assert.equal(detectOperationProtocol('/api/items/[id]'), 'rest')
  })

  test('extractRouteFamily returns RouteFamilyKey assignable to string', () => {
    const fam: RouteFamilyKey = extractRouteFamily('/api/items/[itemId]', undefined)
    const asString: string = fam
    assert.equal(asString, '/api/items')
    assert.equal(
      needsFamily(extractRouteFamily('/page#next-action:abc', undefined)),
      '/page#next-action',
    )
  })

  test('wireTemplateIdentity mints an OperationKey', () => {
    const key: OperationKey = wireTemplateIdentity({
      method: 'post',
      pathTemplate: '/page#next-action:abc',
    })
    assert.equal(key, 'POST /page#next-action:abc')
  })
})
