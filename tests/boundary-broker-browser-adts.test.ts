/**
 * Broker header readers take the shared case-insensitive `HeaderBag` plane (an absent `null` bag reads exactly like an
 * omitted / empty one) and the caller-header projections they hand back are the frozen `RawCallerHeaders` plane, a
 * fresh copy that never aliases the caller's bag.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  canonicalizeCallerHeaders,
  stripRedirectHeaders,
} from '../src/server/boundary/transport/broker-helpers.ts'
import {
  attestedAnonReplayHeaders,
  factRequestHeadersWithDeclaredRouting,
  preWireAnonReplayHeaders,
} from '../src/server/boundary/transport/broker-request-send.ts'
import {
  buildWireCredentialProvenance,
  computeWireCredentialFingerprint,
  normalizeHeaders,
  routeScopeForHop,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  applyHeaderProfile,
  canonicalizeUniqueHeaders,
} from '../src/server/boundary/transport/transport-config.ts'

const CRED_RE = /^(?:authorization|cookie|x-api-key)$/i
const ROUTING = { 'x-tenant-id': { value: 'tenant-a', source: 'declared_routing' as const } }

const provenanceOf = (outboundHeaders: Readonly<Record<string, string>> | null) =>
  buildWireCredentialProvenance({
    outboundHeaders,
    vaultHeaderNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    mergedCookieNames: [],
    personaHandle: null,
    session: null,
    authMutated: false,
  })

describe('caller header admission mints the RawCallerHeaders plane', () => {
  test('a null bag admits as an empty frozen plane', () => {
    const out = canonicalizeCallerHeaders(null)
    assert.deepEqual({ ...out }, {})
    assert.ok(Object.isFrozen(out))
  })

  test('the admitted plane is a frozen copy that never aliases the caller bag', () => {
    const input: Record<string, string> = { Accept: 'application/json' }
    const out = canonicalizeCallerHeaders(input)
    assert.notEqual(out, input)
    assert.ok(Object.isFrozen(out))
    assert.equal(Object.isFrozen(input), false)
    assert.equal(Object.values(out).includes('application/json'), true)
  })

  test('redirect stripping reads a null bag as empty and still folds display-case names', () => {
    assert.deepEqual(stripRedirectHeaders(null, true, true), {})
    assert.deepEqual(stripRedirectHeaders({ Accept: 'a', 'Content-Type': 'b' }, false, true), {
      accept: 'a',
    })
  })
})

describe('anonymous replay projections over HeaderBag', () => {
  test('attested replay of a null probe bag carries nothing and is frozen', () => {
    const out = attestedAnonReplayHeaders(null, { requestHeaders: null }, CRED_RE, {})
    assert.deepEqual({ ...out.headers }, {})
    assert.ok(Object.isFrozen(out.headers))
    assert.equal(out.attested, false)
  })

  test('a null recorded wire bag strips credentials like an empty one', () => {
    const probe = { Authorization: 'Bearer t', Accept: 'a' }
    const viaNull = attestedAnonReplayHeaders(probe, { requestHeaders: null }, CRED_RE, {})
    const viaEmpty = attestedAnonReplayHeaders(probe, { requestHeaders: {} }, CRED_RE, {})
    assert.deepEqual({ ...viaNull.headers }, { ...viaEmpty.headers })
    assert.deepEqual({ ...viaNull.headers }, { Accept: 'a' })
  })

  test('pre-wire replay of a null bag carries only the declared routing value, frozen', () => {
    const out = preWireAnonReplayHeaders(null, CRED_RE, ROUTING)
    assert.deepEqual({ ...out }, { 'x-tenant-id': 'tenant-a' })
    assert.ok(Object.isFrozen(out))
  })

  test('fact headers from null sent / scrubbed bags carry no routing header', () => {
    assert.deepEqual(factRequestHeadersWithDeclaredRouting(null, null, ROUTING), {})
    assert.deepEqual(
      factRequestHeadersWithDeclaredRouting(
        { Accept: 'a' },
        { 'X-Tenant-Id': 'tenant-a' },
        ROUTING,
      ),
      { Accept: 'a', 'x-tenant-id': 'tenant-a' },
    )
  })
})

describe('broker route + credential readers over HeaderBag', () => {
  test('a null hop bag scopes like an empty one; a display-case Next-Action selector still binds', () => {
    assert.deepEqual(routeScopeForHop('POST', '/a', null), routeScopeForHop('POST', '/a', {}))
    const scoped = routeScopeForHop('POST', '/a', { 'Next-Action': ' abc ' })
    assert.equal(typeof scoped === 'string' ? null : scoped.selector, 'abc')
  })

  test('a null outbound bag fingerprints and attests like an empty one', () => {
    assert.deepEqual(normalizeHeaders(null), {})
    assert.deepEqual(provenanceOf(null), provenanceOf({}))
    assert.equal(
      computeWireCredentialFingerprint(null, null, provenanceOf(null)),
      computeWireCredentialFingerprint({}, null, provenanceOf({})),
    )
  })

  test('header profile application reads a null caller bag as empty', () => {
    assert.deepEqual({ ...canonicalizeUniqueHeaders(null, 'test headers') }, {})
    const merged = applyHeaderProfile(
      { http2: false, headerProfile: { userAgent: 'ua/1', headers: { Accept: 'x' } } },
      null,
    )
    assert.deepEqual({ ...merged }, { 'user-agent': 'ua/1', accept: 'x' })
  })
})
