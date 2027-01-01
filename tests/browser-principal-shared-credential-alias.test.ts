/**
 * Stored-XSS writer/viewer distinctness on the production `credentialOf` wiring (`credentialFingerprintOf(core, persona)`,
 * prove-browser-exec-settlement.ts).
 *
 * Two configured personas riding ONE wire credential (the same session cookie) are one principal: the fingerprint the
 * broker attests (`scrubOutboundRequestPlane`) hashes the credential, never the persona label beside it.
 * Clean twin: two personas with different cookies stay distinct. A hop whose wire carries no principal credential
 * keeps its label in the hash, so two such personas never merge into one principal.
 *
 * Defensive QA verification only: pure in-process host primitives, no network.
 */
import { noAnswerError } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { scrubOutboundRequestPlane } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import { buildWireCredentialProvenance } from '../src/server/boundary/transport/broker-types.ts'
import {
  browserPrincipalOf,
  distinctPrincipals,
} from '../src/server/verify/coding-prove/prove-browser-principal.ts'
import {
  buildProveHostCore,
  credentialFingerprintOf,
  exchangeCredentialFingerprintOf,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
]

/** The broker's real pre-redaction wire fingerprint of one persona hop carrying `cookie`. */
function wireFingerprintOf(persona: string, cookie: string): string {
  const outboundHeaders = { cookie, accept: 'text/html' }
  const provenance = buildWireCredentialProvenance({
    outboundHeaders,
    vaultHeaderNames: [],
    vaultCookieNames: ['sid'],
    jarCookieNames: [],
    mergedCookieNames: ['sid'],
    personaHandle: persona,
    session: null,
    authMutated: false,
  })
  const plane = scrubOutboundRequestPlane({
    outboundHeaders,
    effectiveSecrets: [],
    injectedCsrfHeaderName: undefined,
    personaHandle: persona,
    provenance,
  })
  assert.ok(
    plane.credentialFingerprint,
    'the broker attests a fingerprint for an authenticated hop',
  )
  return plane.credentialFingerprint
}

/** Record one attested hop per persona on a real core; return the production `credentialOf` + alice's wire fp. */
function hostWith(cookies: { readonly alice: string; readonly bob: string }) {
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'browser-principal-alias',
    targetOrigin: 'http://127.0.0.1:9',
    personas: PERSONAS,
    send: async () => ({ status: 200, headers: {}, body: '' }),
  })
  const attested = wireFingerprintOf('alice', cookies.alice)
  const aliceWire = unwrapOrThrow(
    exchangeCredentialFingerprintOf(core, 'alice', { kind: 'http', attested }),
    noAnswerError,
  )
  exchangeCredentialFingerprintOf(core, 'bob', {
    kind: 'http',
    attested: wireFingerprintOf('bob', cookies.bob),
  })
  // Exact production wiring (prove-browser-exec-settlement.ts `credentialOf`).
  const credentialOf = (persona: string) => credentialFingerprintOf(core, persona)
  return { credentialOf, aliceWire }
}

describe('stored-XSS viewer distinctness on the production credentialOf wiring', () => {
  it('two persona labels on ONE session cookie are the same principal (never principal_b)', () => {
    const { credentialOf, aliceWire } = hostWith({ alice: 'sid=shared-1', bob: 'sid=shared-1' })
    const writer = browserPrincipalOf('alice', credentialOf, aliceWire)
    const viewer = browserPrincipalOf('bob', credentialOf, null)
    assert.equal(
      distinctPrincipals(writer, viewer),
      false,
      'bob rides alice’s exact wire credential, so a render as bob is a self-render, not cross-principal',
    )
  })

  it('clean twin: two personas on different session cookies stay distinct principals', () => {
    const { credentialOf, aliceWire } = hostWith({ alice: 'sid=alice-1', bob: 'sid=bob-1' })
    const writer = browserPrincipalOf('alice', credentialOf, aliceWire)
    const viewer = browserPrincipalOf('bob', credentialOf, null)
    assert.equal(distinctPrincipals(writer, viewer), true)
  })

  it('two personas with only a tenant selector header are never merged into one principal', () => {
    const planeOf = (persona: string) => {
      const outboundHeaders = { 'x-tenant-id': 't-a', accept: 'text/html' }
      return scrubOutboundRequestPlane({
        outboundHeaders,
        effectiveSecrets: [],
        injectedCsrfHeaderName: undefined,
        personaHandle: persona,
        provenance: buildWireCredentialProvenance({
          outboundHeaders,
          vaultHeaderNames: ['x-tenant-id'],
          vaultCookieNames: [],
          jarCookieNames: [],
          mergedCookieNames: [],
          personaHandle: persona,
          session: null,
          authMutated: false,
        }),
      }).credentialFingerprint
    }
    assert.notEqual(planeOf('alice'), planeOf('bob'))
  })
})
