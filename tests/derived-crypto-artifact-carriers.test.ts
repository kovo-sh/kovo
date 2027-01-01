/**
 * `derived_crypto_binding` binds the attested artifact wherever the request carries it, whatever `alg` the attestation
 * declares: HMAC also signs cookies, opaque bearers and URLs, and `EdDSA` also signs a JWS. The same request
 * attesting bytes it never sent binds nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  sha256Hex,
  verifyDerivedCryptoBindingWitness,
} from '../src/server/kernel/invariants/crypto-forgery.ts'
import { compactJws } from './helpers/compact-jws.ts'

const KEY_CAP = 'cap:h1:signing_key'
const MAC = sha256Hex('fixture-mac')
const SIGNED = `member.${MAC}`
const B64_MAC = Buffer.from(MAC, 'hex').toString('base64')
const JWS = compactJws({ sub: 'service' }, 'EdDSA')

interface Sent {
  readonly alg: string
  readonly artifact: string
  readonly headers?: Record<string, string>
  readonly pathAndQuery?: string
  readonly body?: string
}
const json = { 'content-type': 'application/json; charset=utf-8' }
const form = { 'content-type': 'application/x-www-form-urlencoded' }
const CARRIERS: Readonly<Record<string, Sent>> = {
  'whole header': { alg: 'hmac-sha256', artifact: MAC, headers: { 'x-signature': MAC } },
  'algorithm-prefixed header': {
    alg: 'hmac-sha256',
    artifact: MAC,
    headers: { 'x-signature': `sha256=${MAC}` },
  },
  'timestamped header': {
    alg: 'hmac-sha256',
    artifact: MAC,
    headers: { 'x-signature': `t=1700000000,v1=${MAC}` },
  },
  'quoted header parameter': {
    alg: 'hmac-sha256',
    artifact: B64_MAC,
    headers: { authorization: `Signature keyId="k1", signature="${B64_MAC}"` },
  },
  'opaque bearer': {
    alg: 'hmac-sha256',
    artifact: SIGNED,
    headers: { authorization: `Bearer ${SIGNED}` },
  },
  'signed cookie': {
    alg: 'hmac-sha1',
    artifact: SIGNED,
    headers: { cookie: `theme=dark; session=${SIGNED}` },
  },
  'EdDSA bearer': { alg: 'EdDSA', artifact: JWS, headers: { authorization: `Bearer ${JWS}` } },
  'EdDSA cookie': { alg: 'EdDSA', artifact: JWS, headers: { cookie: `session=${JWS}` } },
  'signed URL query': { alg: 'hmac-sha256', artifact: MAC, pathAndQuery: `/in?id=7&sig=${MAC}` },
  'signed URL path': { alg: 'hmac-sha256', artifact: SIGNED, pathAndQuery: `/in/${SIGNED}/file` },
  'JSON body field': {
    alg: 'hmac-sha256',
    artifact: MAC,
    headers: json,
    body: JSON.stringify({ id: 7, auth: { signature: MAC } }),
  },
  'form body field': {
    alg: 'hmac-sha256',
    artifact: MAC,
    headers: form,
    body: `id=7&signature=${MAC}`,
  },
}

const binds = (sent: Sent, attested: string): boolean => {
  const entry = {
    exchangeId: 'to',
    timestampMs: 2_000,
    step: {
      id: 'to',
      arm: 'probe',
      method: 'POST',
      status: 200,
      pathAndQuery: sent.pathAndQuery ?? '/in',
      requestHeaders: sent.headers ?? {},
      requestBody: sent.body ?? '',
    },
    cryptoAttestations: [
      {
        derivedFromCapabilityId: KEY_CAP,
        alg: sent.alg,
        artifactDigest: sha256Hex(attested),
        timestampMs: 1_500,
      },
    ],
  } as unknown as HostTranscriptEntry
  return verifyDerivedCryptoBindingWitness(
    { kind: 'derived_crypto_binding', fromHopId: 'h1', toHopId: 'h2', sourceCapabilityId: KEY_CAP },
    'h1',
    'h2',
    [{ sourceId: 'from', timestampMs: 1_000 }],
    [entry],
  ).ok
}

for (const [carrier, sent] of Object.entries(CARRIERS))
  test(`@kernel derived artifact in a ${carrier} binds; bytes never sent do not`, () => {
    assert.equal(binds(sent, sent.artifact), true)
    assert.equal(binds(sent, `${sent.artifact}0`), false)
    assert.equal(binds(sent, ''), false, 'an empty part is no artifact')
  })
