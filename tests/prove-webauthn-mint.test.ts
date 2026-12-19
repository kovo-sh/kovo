/**
 * Host-minted WebAuthn P-256 credentials (`prove-webauthn-mint.ts`): seeded determinism, CTAP2 COSE key bytes,
 * `none` attestation layout, and a `node:crypto.verify` round trip of the assertion signature under the COSE key.
 */
import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { describe, it } from 'node:test'
import { mintWebauthnCredential } from '../src/server/verify/coding-prove/prove-webauthn-mint.ts'

const CEREMONY = {
  rpId: 'app.test',
  origin: 'https://app.test',
  challenge: Buffer.from('host-challenge-0001'),
}

function counterSink(): { onCounter: (name: string) => void; names: string[] } {
  const names: string[] = []
  return { onCounter: name => void names.push(name), names }
}

/** Rebuild a verifier key from the COSE map bytes `a5 01 02 03 26 20 01 21 58 20 <x> 22 58 20 <y>`. */
function keyFromCose(cose: Buffer) {
  assert.deepEqual(
    [...cose.subarray(0, 10)],
    [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
  )
  const x = cose.subarray(10, 42)
  assert.deepEqual([...cose.subarray(42, 45)], [0x22, 0x58, 0x20])
  const y = cose.subarray(45, 77)
  assert.equal(cose.length, 77)
  return createPublicKey({
    key: { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') },
    format: 'jwk',
  })
}

describe('mintWebauthnCredential', () => {
  it('derives a stable P-256 keypair and credential id from a seed and counts every mint', () => {
    const sink = counterSink()
    const seed = Buffer.from('persona-b-seed')
    const a = mintWebauthnCredential({ kind: 'seeded', seed }, sink)
    const b = mintWebauthnCredential({ kind: 'seeded', seed }, sink)
    const other = mintWebauthnCredential(
      { kind: 'seeded', seed: Buffer.from('persona-c-seed') },
      sink,
    )
    const live = mintWebauthnCredential({ kind: 'host_random' }, sink)
    assert.deepEqual(a.cosePublicKey, b.cosePublicKey)
    assert.deepEqual(a.credentialId, b.credentialId)
    assert.notDeepEqual(a.cosePublicKey, other.cosePublicKey)
    assert.notDeepEqual(a.cosePublicKey, live.cosePublicKey)
    assert.equal(a.credentialId.length, 32)
    assert.equal(a.credentialIdB64u, a.credentialId.toString('base64url'))
    assert.equal(a.publicKey.asymmetricKeyType, 'ec')
    assert.equal(a.publicKey.asymmetricKeyDetails?.namedCurve, 'prime256v1')
    assert.deepEqual(sink.names, Array(4).fill('coding_prove.mint.webauthn_keypair'))
    assert.throws(
      () => mintWebauthnCredential({ kind: 'seeded', seed: Buffer.alloc(0) }, sink),
      /non-empty seed/,
    )
  })

  it('encodes the COSE ES256 key as the same point as the exported public key', () => {
    const cred = mintWebauthnCredential({ kind: 'host_random' }, { onCounter: undefined })
    const fromCose = keyFromCose(cred.cosePublicKey)
    assert.deepEqual(fromCose.export({ format: 'jwk' }), cred.publicKey.export({ format: 'jwk' }))
  })

  it('emits a none-format attestation object wrapping attested credential data', () => {
    const cred = mintWebauthnCredential(
      { kind: 'seeded', seed: Buffer.from('attest') },
      { onCounter: undefined },
    )
    const att = cred.attest(CEREMONY)
    const cd = JSON.parse(att.clientDataJSON.toString('utf8'))
    assert.deepEqual(cd, {
      type: 'webauthn.create',
      challenge: CEREMONY.challenge.toString('base64url'),
      origin: CEREMONY.origin,
      crossOrigin: false,
    })
    const ad = att.authenticatorData
    assert.deepEqual(ad.subarray(0, 32), createHash('sha256').update(CEREMONY.rpId).digest())
    assert.equal(ad[32], 0x45)
    assert.equal(ad.readUInt32BE(33), 0)
    assert.deepEqual(ad.subarray(37, 53), Buffer.alloc(16))
    assert.equal(ad.readUInt16BE(53), 32)
    assert.deepEqual(ad.subarray(55, 87), cred.credentialId)
    assert.deepEqual(ad.subarray(87), cred.cosePublicKey)
    const head = Buffer.concat([
      Buffer.of(0xa3, 0x63),
      Buffer.from('fmt'),
      Buffer.of(0x64),
      Buffer.from('none'),
      Buffer.of(0x67),
      Buffer.from('attStmt'),
      Buffer.of(0xa0, 0x68),
      Buffer.from('authData'),
      Buffer.of(0x58, ad.length),
    ])
    assert.deepEqual(att.attestationObject, Buffer.concat([head, ad]))
  })

  it('signs assertions that node:crypto.verify accepts under the COSE key, with a rising sign count', () => {
    const cred = mintWebauthnCredential(
      { kind: 'seeded', seed: Buffer.from('assert') },
      { onCounter: undefined },
    )
    const key = keyFromCose(cred.cosePublicKey)
    const first = cred.assert(CEREMONY)
    const second = cred.assert({ ...CEREMONY, challenge: Buffer.from('host-challenge-0002') })
    assert.deepEqual([first.signCount, second.signCount], [1, 2])
    for (const a of [first, second]) {
      assert.equal(JSON.parse(a.clientDataJSON.toString('utf8')).type, 'webauthn.get')
      assert.equal(a.authenticatorData.length, 37)
      assert.equal(a.authenticatorData[32], 0x05)
      assert.equal(a.authenticatorData.readUInt32BE(33), a.signCount)
      const signed = Buffer.concat([
        a.authenticatorData,
        createHash('sha256').update(a.clientDataJSON).digest(),
      ])
      assert.equal(verify('sha256', signed, { key, dsaEncoding: 'der' }, a.signature), true)
      const tampered = Buffer.from(signed)
      tampered[tampered.length - 1] ^= 0x01
      assert.equal(verify('sha256', tampered, { key, dsaEncoding: 'der' }, a.signature), false)
    }
    const otherKey = keyFromCose(
      mintWebauthnCredential({ kind: 'host_random' }, { onCounter: undefined }).cosePublicKey,
    )
    const signed = Buffer.concat([
      first.authenticatorData,
      createHash('sha256').update(first.clientDataJSON).digest(),
    ])
    assert.equal(
      verify('sha256', signed, { key: otherKey, dsaEncoding: 'der' }, first.signature),
      false,
    )
  })
})
