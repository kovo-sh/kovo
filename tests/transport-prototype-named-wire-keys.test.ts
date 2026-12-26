/**
 * Transport header and cookie planes keep names that collide with `Object.prototype` members (`__proto__`,
 * `constructor`) as ordinary own entries, in order: a plain `{}` accumulator would silently lose the `__proto__` field.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  attestedAnonReplayHeaders,
  preWireAnonReplayHeaders,
} from '../src/server/boundary/transport/broker-request-send.ts'
import { attestVaultCookieSameSite } from '../src/server/boundary/transport/broker-vault-cookie-samesite.ts'
import { normalizeIncomingHeaders } from '../src/server/boundary/transport/canary-broker-callback.ts'
import { withCarrierCredential } from '../src/server/boundary/transport/persona-credential-carrier.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../src/server/proof-kernel/reflection.ts'

const PAIRS = [
  ['__proto__', 'p'],
  ['constructor', 'c'],
  ['x-ok', 'v'],
] as const
const wire = (): Record<string, string> => Object.fromEntries(PAIRS)

test('anonymous replay headers keep prototype-named fields and still strip credentials', () => {
  const probe = { ...wire(), authorization: 'Bearer script' }
  const attested = attestedAnonReplayHeaders(probe, undefined, AUTH_OR_BYPASS_HEADER_RE, {})
  assert.deepEqual(Object.entries(attested.headers), PAIRS)
  const preWire = preWireAnonReplayHeaders(probe, AUTH_OR_BYPASS_HEADER_RE, {})
  assert.deepEqual(Object.entries(preWire), PAIRS)
})

test('an adopted credential replaces only the carrier header', () => {
  const out = withCarrierCredential(
    { ...wire(), authorization: 'Bearer old' },
    { kind: 'header', header: 'Authorization', bearer: true, current: 'old', adopt: () => {} },
    'new',
  )
  assert.deepEqual(Object.entries(out), [...PAIRS, ['Authorization', 'Bearer new']])
})

test('an inbound canary callback keeps prototype-named headers', () => {
  assert.deepEqual(Object.entries(normalizeIncomingHeaders(wire())), PAIRS)
})

test('a prototype-named vault cookie keeps its SameSite attestation', () => {
  const attest = (jarCookies: Parameters<typeof attestVaultCookieSameSite>[0]['jarCookies']) =>
    attestVaultCookieSameSite({
      vaultCookieNames: ['__proto__'],
      vaultCookies: new Map([['__proto__', 'v']]),
      records: [
        {
          name: '__proto__',
          value: 'v',
          domain: 'app.example',
          path: '/',
          issuedSameSite: 'None',
        },
      ],
      jarCookies,
      reissued: new Set(),
    })
  assert.deepEqual(Object.entries(attest([]) ?? {}), [['__proto__', 'None']])
  const diverging = {
    name: '__proto__',
    sameSite: { kind: 'wire_attested', issued: 'Lax' },
  } as const
  assert.equal(attest([diverging]), null)
})
