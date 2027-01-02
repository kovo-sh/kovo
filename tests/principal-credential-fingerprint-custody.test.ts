/**
 * Purpose-separated credential custody: principal identity hashes only forwarding credentials plus broker/vault
 * attested custody headers; rotating anti-forgery and locale headers never split one principal, and an attested
 * non-`x-` custody header (`apikey`) is a per-persona identity that never rides an anon control.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { injectPersonaHeadersOntoOutbound } from '../src/server/broker-session-isolation.ts'
import {
  buildWireCredentialProvenance,
  computeWireCredentialFingerprint,
} from '../src/server/boundary/transport/broker-types.ts'
import { computeCredentialFingerprint } from '../src/server/boundary/transport/credential-fingerprint.ts'
import {
  isPrincipalCredentialHeader,
  isRedactionCandidateHeader,
  isSessionCaptureHeader,
} from '../src/server/core/http/credential-headers.ts'

const SESSION = 'sess_Q8vN3kT7xLm2Pz9RwB4cYh6J'
const PERSONA_KEY_A = 'synthetic-persona-key-A-7c1e9f40b2d84a6e'
const PERSONA_KEY_B = 'synthetic-persona-key-B-3f5a8d21c9e04b7a'

function wire(
  headers: Record<string, string>,
  vaultHeaderNames: readonly string[],
  injectedCsrfHeaderName?: string,
) {
  return buildWireCredentialProvenance({
    outboundHeaders: headers,
    vaultHeaderNames,
    vaultCookieNames: [],
    jarCookieNames: headers.cookie ? ['sid'] : [],
    mergedCookieNames: headers.cookie ? ['sid'] : [],
    injectedCsrfHeaderName,
    personaHandle: vaultHeaderNames.length > 0 ? 'persona' : null,
    session: 's1',
    authMutated: false,
  })
}

describe('principal credential fingerprint custody', () => {
  it('one cookie session rotating x-csrf-token keeps one principal (no distinct-principal split)', () => {
    const first = { cookie: `sid=${SESSION}`, 'x-csrf-token': 'rotating-anti-forgery-0001-a9f3' }
    const second = { cookie: `sid=${SESSION}`, 'x-csrf-token': 'rotating-anti-forgery-0002-7be1' }
    const principalA = computeCredentialFingerprint(first, [])
    assert.notEqual(principalA, 'anon')
    assert.equal(
      principalA,
      computeCredentialFingerprint(second, []),
      'kernel distinctPrincipal vetoes equal fingerprints',
    )

    for (const injected of ['x-csrf-token', undefined]) {
      const provA = wire(first, [], injected)
      const provB = wire(second, [], injected)
      assert.equal(
        computeWireCredentialFingerprint(first, null, provA),
        computeWireCredentialFingerprint(second, null, provB),
        `wire fingerprint ignores rotating anti-forgery header (injected=${String(injected)})`,
      )
    }
    const csrfOnly = wire({ 'x-csrf-token': 'rotating-anti-forgery-0001-a9f3' }, [])
    assert.equal(
      csrfOnly.authenticated,
      false,
      'an anti-forgery header alone is never caller-minted auth',
    )
  })

  it('an attested apikey custody header is a per-persona identity and never rides an anon control', () => {
    const alice = { apikey: PERSONA_KEY_A, accept: 'application/json' }
    const bob = { apikey: PERSONA_KEY_B, accept: 'application/json' }
    const fpAlice = computeCredentialFingerprint(alice, ['apikey'])
    const fpBob = computeCredentialFingerprint(bob, ['apikey'])
    assert.notEqual(fpAlice, 'anon')
    assert.notEqual(fpBob, 'anon')
    assert.notEqual(fpAlice, fpBob, 'distinct attested keys are distinct principals')
    assert.equal(isPrincipalCredentialHeader('APIKey', new Set(['apikey'])), true)
    assert.equal(
      isPrincipalCredentialHeader('apikey', new Set()),
      false,
      'unattested names never enter identity',
    )
    assert.equal(isRedactionCandidateHeader('apikey'), true)
    assert.notEqual(
      computeWireCredentialFingerprint(alice, null, wire(alice, ['apikey'])),
      computeWireCredentialFingerprint(bob, null, wire(bob, ['apikey'])),
      'wire fingerprint hashes the attested custody value even without a persona label',
    )

    const anonOutbound: Record<string, string> = { accept: 'application/json' }
    const injected = injectPersonaHeadersOntoOutbound({
      includePersona: false,
      personaHeaders: { apikey: PERSONA_KEY_A },
      outboundHeaders: anonOutbound,
      stripSensitiveHeaders: false,
      setHeader: (headers, key, value) => {
        headers[key] = value
      },
    })
    assert.deepEqual(injected.vaultHeaderNames, [])
    assert.equal(anonOutbound.apikey, undefined, 'anon control carries no custody header')
    const anonProv = wire(anonOutbound, injected.vaultHeaderNames)
    assert.equal(anonProv.authenticated, false)
    assert.equal(computeCredentialFingerprint(anonOutbound, injected.vaultHeaderNames), 'anon')
  })

  it('two aliases of one account with different x-session-locale headers hash identically', () => {
    const bearer = `Bearer ${PERSONA_KEY_A}`
    const aliasEn = {
      authorization: bearer,
      'x-session-locale': 'en-US',
      'x-kovo-persona': 'alice',
    }
    const aliasFr = {
      Authorization: bearer,
      'x-session-locale': 'fr-FR',
      'x-kovo-persona': 'alice-alias',
    }
    assert.equal(
      computeCredentialFingerprint(aliasEn, ['authorization']),
      computeCredentialFingerprint(aliasFr, []),
    )
    const jarEn = { cookie: `sid=${SESSION}`, 'x-session-locale': 'en-US' }
    const jarFr = { cookie: `sid=${SESSION}`, 'x-session-locale': 'fr-FR' }
    assert.equal(computeCredentialFingerprint(jarEn, []), computeCredentialFingerprint(jarFr, []))
    assert.equal(
      isRedactionCandidateHeader('x-session-locale'),
      true,
      'redaction projection may over-include',
    )
  })

  it('session capture keeps request credentials and anti-forgery replay headers, never cookies or locale', () => {
    for (const name of [
      'Authorization',
      'x-api-key',
      'x-access-token',
      'X-CSRF-Token',
      'x-xsrf-token',
    ]) {
      assert.equal(isSessionCaptureHeader(name), true, name)
    }
    for (const name of ['cookie', 'x-session-locale', 'accept'])
      assert.equal(isSessionCaptureHeader(name), false, name)
  })
})
