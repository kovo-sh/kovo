/**
 * H-P0-2: a cookie persona whose vault exports an anti-forgery header keeps ONE principal fingerprint across a GET
 * (no anti-forgery header) and a POST (with it), so PRG setup lineage links to the owner readback. Distinct
 * principals (different cookies or attested custody tokens) still never collide.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildWireCredentialProvenance,
  computeWireCredentialFingerprint,
} from '../src/server/boundary/transport/broker-types.ts'
import { computeCredentialFingerprint } from '../src/server/boundary/transport/credential-fingerprint.ts'
import { isPrincipalCredentialHeader } from '../src/server/core/http/credential-headers.ts'

const VAULT_HEADERS = ['x-csrf-token', 'private-token'] as const

function fingerprint(headers: Record<string, string>, persona: string): string {
  const cookieNames = (headers['Cookie'] ?? '')
    .split(';')
    .map(c => c.split('=')[0]!.trim())
    .filter(Boolean)
  const prov = buildWireCredentialProvenance({
    outboundHeaders: headers,
    vaultHeaderNames: [...VAULT_HEADERS],
    vaultCookieNames: cookieNames,
    jarCookieNames: [],
    mergedCookieNames: cookieNames,
    personaHandle: persona,
    session: null,
    authMutated: false,
  })
  return computeWireCredentialFingerprint(headers, persona, prov)
}

describe('csrf header credential fingerprint', () => {
  test('vault-exported anti-forgery header never splits one cookie persona (GET vs POST)', () => {
    const get = fingerprint({ Cookie: 'sid=owner-session-1', Accept: 'text/html' }, 'owner')
    const post = fingerprint(
      {
        Cookie: 'sid=owner-session-1',
        'X-CSRF-Token': 'rotating-form-token-abc',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      'owner',
    )
    assert.equal(post, get)
    const rotated = fingerprint(
      { Cookie: 'sid=owner-session-1', 'X-CSRF-Token': 'rotating-form-token-xyz' },
      'owner',
    )
    assert.equal(rotated, get)
  })

  test('distinct cookie principals stay distinct even with identical anti-forgery headers', () => {
    const csrf = { 'X-CSRF-Token': 'same-form-token' }
    const a = fingerprint({ Cookie: 'sid=session-a', ...csrf }, 'owner')
    const b = fingerprint({ Cookie: 'sid=session-b', ...csrf }, 'owner')
    assert.notEqual(a, b)
    const bearerA = fingerprint({ Authorization: 'Bearer session-a', ...csrf }, 'owner')
    const bearerB = fingerprint({ Authorization: 'Bearer session-b', ...csrf }, 'owner')
    assert.notEqual(bearerA, bearerB)
    assert.notEqual(
      fingerprint({ Cookie: 'sid=session-a' }, 'owner'),
      fingerprint({ Cookie: 'sid=session-a' }, 'member'),
    )
  })

  test('attested custody tokens keep hashing; distinct tokens never collide', () => {
    const a = fingerprint({ Cookie: 'sid=s', 'Private-Token': 'tok-a' }, 'owner')
    const b = fingerprint({ Cookie: 'sid=s', 'Private-Token': 'tok-b' }, 'owner')
    assert.notEqual(a, b)
    assert.equal(isPrincipalCredentialHeader('Private-Token', new Set(['private-token'])), true)
  })

  test('attestation never promotes a request-shaping header to a principal credential', () => {
    const attested = new Set(['x-csrf-token', 'x-tenant-id', 'accept-language', 'sec-fetch-site'])
    for (const name of attested)
      assert.equal(isPrincipalCredentialHeader(name, attested), false, name)
    for (const name of ['cookie', 'authorization', 'x-api-key', 'x-session-token'])
      assert.equal(isPrincipalCredentialHeader(name, new Set()), true, name)
  })

  test('R3-05 review: an attested double-submit anti-forgery pair never masks the session cookie', () => {
    const attested = ['x-csrf-token']
    const fp = (sid: string, csrf: string): string =>
      computeCredentialFingerprint(
        { cookie: `sid=${sid}; csrftoken=${csrf}`, 'x-csrf-token': csrf },
        attested,
      )
    assert.equal(
      fp('owner-session-1', 'dbl-csrf-aaaa1111'),
      fp('owner-session-1', 'dbl-csrf-bbbb2222'),
    )
    assert.notEqual(
      fp('owner-session-1', 'dbl-csrf-aaaa1111'),
      fp('owner-session-2', 'dbl-csrf-aaaa1111'),
    )
    assert.notEqual(fp('owner-session-1', 'dbl-csrf-aaaa1111'), 'anon')
  })
})
