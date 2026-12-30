/**
 * Host-minted WebAuthn P-256 credentials (`prove-webauthn-mint.ts`): seeded determinism, CTAP2 COSE key bytes,
 * `none` attestation layout, and a `node:crypto.verify` round trip of the assertion signature under the COSE key.
 * `kovo.mint('webauthnKeypair')`: WebAuthn L3 JSON, the round's mint ledger, the wrong-key `tamperedGet`, key custody.
 */
import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { describe, it } from 'node:test'
import { roundMintKindsOf } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  mintRoundPasskey,
  mintWebauthnCredential,
} from '../src/server/verify/coding-prove/prove-webauthn-mint.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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

const CHALLENGE = Buffer.from('challenge-0001').toString('base64url')
const B64URL = /^[A-Za-z0-9_-]+$/
const bytesOf = (v: string) => Buffer.from(v, 'base64url')

function roundPasskey() {
  const { webauthnMints } = newRoundExecLedgers()
  const core = { onCounter: undefined, targetOrigin: 'https://app-a.example:8443' }
  const passkey = mintRoundPasskey(core, { webauthnMints })
  return { passkey, webauthnMints, record: webauthnMints[0]! }
}

type Signed = ReturnType<ReturnType<typeof roundPasskey>['passkey']['get']>
/** Whether the relying party holding the COSE key accepts the sign-in. */
function accepts(cosePublicKeyB64u: string, { response }: Signed): boolean {
  const over = Buffer.concat([
    bytesOf(response.authenticatorData),
    createHash('sha256').update(bytesOf(response.clientDataJSON)).digest(),
  ])
  const key = keyFromCose(bytesOf(cosePublicKeyB64u))
  return verify('sha256', over, { key, dsaEncoding: 'der' }, bytesOf(response.signature))
}

/** The `r` and `s` lengths of a strict DER ECDSA signature: minimal positive integers and no trailing byte. */
function assertStrictDer(der: Buffer): void {
  assert.deepEqual([der[0], der[1]], [0x30, der.length - 2])
  let at = 2
  for (const name of ['r', 's']) {
    assert.equal(der[at], 0x02, name)
    const int = der.subarray(at + 2, at + 2 + der[at + 1]!)
    assert.ok(int.length >= 1 && int.length <= 33, name)
    assert.ok(int[0]! < 0x80, `${name} is positive`)
    assert.ok(int[0] !== 0 || int[1]! >= 0x80, `${name} is minimal`)
    at += 2 + int.length
  }
  assert.equal(at, der.length)
}

describe("kovo.mint('webauthnKeypair')", () => {
  it('create answers with the L3 registration JSON for the target origin by default', () => {
    const { passkey, record } = roundPasskey()
    const made = passkey.create({ challenge: CHALLENGE, user: { id: 'dTE' } })
    assert.deepEqual(JSON.parse(JSON.stringify(made)), made, 'JSON-safe')
    assert.deepEqual([made.id, made.rawId, made.type], [passkey.id, passkey.id, 'public-key'])
    assert.equal(made.response.publicKeyAlgorithm, -7)
    const { clientDataJSON, attestationObject, authenticatorData, publicKey } = made.response
    for (const v of [made.id, clientDataJSON, attestationObject, authenticatorData, publicKey])
      assert.match(v, B64URL)
    const client = JSON.parse(bytesOf(clientDataJSON).toString('utf8'))
    assert.deepEqual(
      [client.type, client.challenge, client.origin],
      ['webauthn.create', CHALLENGE, 'https://app-a.example:8443'],
    )
    assert.deepEqual(
      bytesOf(authenticatorData).subarray(0, 32),
      createHash('sha256').update('app-a.example').digest(),
    )
    const spki = createPublicKey({ key: bytesOf(publicKey), format: 'der', type: 'spki' })
    const cose = keyFromCose(bytesOf(record.cosePublicKeyB64u))
    assert.deepEqual(spki.export({ format: 'jwk' }), cose.export({ format: 'jwk' }))
  })

  it('get answers with the L3 authentication JSON and the enrolled user handle', () => {
    const { passkey, record } = roundPasskey()
    assert.equal('userHandle' in passkey.get({ challenge: CHALLENGE }).response, false)
    passkey.create({ publicKey: { challenge: CHALLENGE, user: { id: 'dTE' } } })
    const signed = passkey.get({ challenge: CHALLENGE, rpId: 'example' })
    assert.equal(signed.response.userHandle, 'dTE')
    assert.deepEqual(
      bytesOf(signed.response.authenticatorData).subarray(0, 32),
      createHash('sha256').update('example').digest(),
    )
    for (const v of Object.values(signed.response)) assert.match(v, B64URL)
    assert.equal(accepts(record.cosePublicKeyB64u, signed), true)
  })

  it('takes the challenge and the user id as bytes too, and refuses what is neither', () => {
    const { passkey } = roundPasskey()
    const made = passkey.create({
      challenge: new Uint8Array(bytesOf(CHALLENGE)),
      user: { id: new Uint8Array([0x75, 0x31]) },
    })
    const client = JSON.parse(bytesOf(made.response.clientDataJSON).toString('utf8'))
    assert.equal(client.challenge, CHALLENGE)
    assert.equal(passkey.get({ challenge: CHALLENGE }).response.userHandle, 'dTE')
    for (const challenge of [undefined, '', 'not base64url!', new Uint8Array(), [1, 2], 7])
      for (const ceremony of [passkey.create, passkey.get, passkey.tamperedGet])
        assert.throws(() => ceremony({ challenge }), /options\.challenge must be/)
  })

  it('tamperedGet differs from get in a valid-DER signature no enrolled key verifies', () => {
    const { passkey, record } = roundPasskey()
    passkey.create({ challenge: CHALLENGE, user: { id: 'dTE' } })
    const before = passkey.get({ challenge: CHALLENGE })
    const decoys = Array.from({ length: 8 }, () => passkey.tamperedGet({ challenge: CHALLENGE }))
    const after = passkey.get({ challenge: CHALLENGE })
    const count = (s: Signed) => bytesOf(s.response.authenticatorData).readUInt32BE(33)
    for (const [i, decoy] of decoys.entries()) {
      assertStrictDer(bytesOf(decoy.response.signature))
      assert.equal(accepts(record.cosePublicKeyB64u, decoy), false)
      assert.deepEqual([decoy.id, decoy.response.userHandle], [before.id, 'dTE'])
      assert.equal(decoy.response.clientDataJSON, before.response.clientDataJSON)
      // A rising counter: a relying party can refuse the decoy for its signature alone.
      assert.equal(count(decoy), count(before) + 1 + i)
    }
    assert.equal(count(after), count(before) + decoys.length + 1)
    assert.deepEqual(
      [before, after].map(s => accepts(record.cosePublicKeyB64u, s)),
      [true, true],
    )
  })

  it('records the public identity and every string the host made on the round ledger', () => {
    const { passkey, webauthnMints, record } = roundPasskey()
    const made = passkey.create({ challenge: CHALLENGE, user: { id: 'dTE' } })
    const signed = [passkey.get, passkey.tamperedGet].map(sign => sign({ challenge: CHALLENGE }))
    assert.equal(webauthnMints.length, 1)
    assert.equal(record.credentialIdB64u, passkey.id)
    const { clientDataJSON, attestationObject, authenticatorData, publicKey } = made.response
    const own = [clientDataJSON, attestationObject, authenticatorData, publicKey]
    for (const { response: r } of signed)
      own.push(r.clientDataJSON, r.authenticatorData, r.signature)
    assert.deepEqual(record.emitted, new Set([passkey.id, ...own]))
    // The caller chose the user handle: repeating it never makes it a host mint.
    assert.equal(record.emitted.has('dTE'), false)
  })

  it('names the mint kind among the round mints only once a passkey was minted', () => {
    const { webauthnMints } = roundPasskey()
    const none = { mints: new Map(), oobMints: [], browserExecNonces: [], webauthnMints: [] }
    assert.deepEqual([...roundMintKindsOf(none)], [])
    assert.deepEqual([...roundMintKindsOf({ ...none, webauthnMints })], ['webauthnKeypair'])
  })

  it('crosses the sandbox as plain strings and never hands the script or the ledger a private key', async () => {
    const { webauthnMints, passkey } = roundPasskey()
    passkey.create({ challenge: CHALLENGE })
    assert.deepEqual(Object.keys(webauthnMints[0]!).sort(), [
      'cosePublicKeyB64u',
      'credentialIdB64u',
      'emitted',
    ])
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'webauthn-mint',
      targetOrigin: 'https://app-a.example',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      onCounter: undefined,
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const passkey = kovo.mint('webauthnKeypair')
        const challenge = new Uint8Array([1, 2, 3])
        const answers = [passkey.create({ challenge }), passkey.get({ challenge }), passkey.tamperedGet({ challenge })]
        const kinds = answers.flatMap(a => Object.entries(a.response).map(([k, v]) => k + ':' + typeof v))
        return { members: Object.getOwnPropertyNames(passkey).sort(), kinds, answers }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const seen = out.returnValue as { members: string[]; kinds: string[]; answers: Signed[] }
    assert.deepEqual(seen.members, ['create', 'get', 'id', 'tamperedGet'])
    assert.deepEqual(seen.kinds, [
      ...['clientDataJSON:string', 'attestationObject:string', 'authenticatorData:string'],
      ...['publicKey:string', 'publicKeyAlgorithm:number', 'transports:object'],
      ...['clientDataJSON:string', 'authenticatorData:string', 'signature:string'],
      ...['clientDataJSON:string', 'authenticatorData:string', 'signature:string'],
    ])
    const client = JSON.parse(bytesOf(seen.answers[0]!.response.clientDataJSON).toString('utf8'))
    assert.equal(client.challenge, 'AQID')
    assert.doesNotMatch(JSON.stringify(seen), /private|"d":/i)
  })
})
