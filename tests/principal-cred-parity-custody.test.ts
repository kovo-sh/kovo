/**
 * `principalCredParity` reads sealed broker custody (HMAC credential atoms) when the host scrubbed the header plane,
 * and fails closed (`unknown`) when one side is custody-sealed and the other is a header-plane fact: a scrubbed
 * custody exchange can never read as `distinct` from (or `same` as) a raw-header exchange.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import {
  principalCredIdentity,
  principalCredParity,
} from '../src/server/kernel/support/request-credentials.ts'

const custody = (persona: string, raw: string | null): RawFactExchangeInput['wireAuthCustody'] => {
  const hmac = raw as WireBindingHmac | null
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: hmac
        ? [{ carrier: 'header', name: 'authorization', valueHmac: hmac }]
        : [],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: hmac
        ? { kind: 'persona', personaHandle: persona, atomHmacs: [hmac] }
        : { kind: 'unbound' },
    },
  }
}

function facts(...raws: Array<Partial<RawFactExchangeInput>>): FactExchange[] {
  const exchanges = raws.map((r, i) => ({
    exchangeId: `x${i}`,
    seq: i,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: '/docs',
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '[]',
    ...r,
  })) as RawFactExchangeInput[]
  return [...buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }).exchanges]
}

test('custody-sealed exchanges compare by HMAC atoms over a scrubbed header plane', () => {
  const [a1, a2, b, anon] = facts(
    { actorPersona: 'alice', wireAuthCustody: custody('alice', 'h-alice') },
    { actorPersona: 'alice', wireAuthCustody: custody('alice', 'h-alice') },
    { actorPersona: 'bob', wireAuthCustody: custody('bob', 'h-bob') },
    { wireAuthCustody: custody('anonymous', null) },
  )
  assert.equal(principalCredParity(a1!, a2!), 'same')
  assert.equal(principalCredParity(a1!, b!), 'distinct')
  assert.equal(principalCredIdentity(anon!).kind, 'none')
  assert.equal(principalCredParity(anon!, b!), 'unknown')
})

test('one custody-sealed side against one header-plane side is unknown, never distinct or same', () => {
  const [sealed, header] = facts(
    { actorPersona: 'alice', wireAuthCustody: custody('alice', 'h-alice') },
    { actorPersona: 'bob', requestHeaders: { authorization: 'Bearer bob-token' } },
  )
  assert.equal(principalCredParity(sealed!, header!), 'unknown')
  assert.equal(principalCredParity(header!, sealed!), 'unknown')
  assert.equal(principalCredIdentity(header!).kind, 'key')
})
