/**
 * Host-minted WebAuthn passkey credentials (`layer: verify`, C104a W0-C2): a pure `node:crypto` ECDSA P-256 keypair
 * (COSE alg ES256) with the authenticator side of a `none`-attestation registration and of signed assertions, so an
 * isolated persona can enroll and use a passkey without a third-party authenticator. The private key never leaves the
 * returned credential: callers get the COSE public key, the attestation object, and per-ceremony clientDataJSON +
 * authenticatorData + DER signature over `authenticatorData || SHA-256(clientDataJSON)` (WebAuthn L2 §6.3.3).
 *
 * Key source is an explicit ADT: `host_random` (live custody) or `seeded` (deterministic, replayable from a recorded
 * seed). The sign counter is per credential and strictly increasing; each mint emits
 * `coding_prove.mint.webauthn_keypair`.
 */
import {
  createECDH,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  type KeyObject,
} from 'node:crypto'
import type { ProveHostCore } from './prove-host-core.ts'

/** Where the P-256 private scalar comes from. `seeded` derives it (and the credential id) from the seed bytes. */
export type WebauthnKeySource =
  | { readonly kind: 'host_random' }
  | { readonly kind: 'seeded'; readonly seed: Uint8Array }

/** One relying-party ceremony: the RP id hashed into authenticatorData and the origin echoed in clientDataJSON. */
export interface WebauthnCeremony {
  readonly rpId: string
  readonly origin: string
  readonly challenge: Uint8Array
}

export interface WebauthnAttestation {
  readonly clientDataJSON: Buffer
  readonly attestationObject: Buffer
  readonly authenticatorData: Buffer
}

export interface WebauthnAssertion {
  readonly clientDataJSON: Buffer
  readonly authenticatorData: Buffer
  /** ASN.1 DER ECDSA-SHA256 signature over `authenticatorData || SHA-256(clientDataJSON)`. */
  readonly signature: Buffer
  readonly signCount: number
}

export interface WebauthnCredential {
  readonly credentialId: Buffer
  readonly credentialIdB64u: string
  /** CTAP2-canonical COSE_Key map `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`. */
  readonly cosePublicKey: Buffer
  readonly publicKey: KeyObject
  readonly attest: (ceremony: WebauthnCeremony) => WebauthnAttestation
  readonly assert: (ceremony: WebauthnCeremony) => WebauthnAssertion
}

/** CBOR subset needed by COSE keys and `none` attestation objects (RFC 8949 major types 0, 1, 2, 3, 5). */
type Cbor =
  | { readonly kind: 'int'; readonly value: number }
  | { readonly kind: 'bytes'; readonly value: Uint8Array }
  | { readonly kind: 'text'; readonly value: string }
  | { readonly kind: 'map'; readonly entries: readonly (readonly [Cbor, Cbor])[] }

const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
const SCALAR_BYTES = 32
const CREDENTIAL_ID_BYTES = 32
const AAGUID_NONE = Buffer.alloc(16)
// Authenticator data flags (WebAuthn L2 §6.1): UP (user present), UV (user verified), AT (attested credential data).
const FLAG_UP = 0x01
const FLAG_UV = 0x04
const FLAG_AT = 0x40
// COSE (RFC 9053): kty EC2 = 2, alg ES256 = -7, crv P-256 = 1.
const COSE_KTY_EC2 = 2
const COSE_ALG_ES256 = -7
const COSE_CRV_P256 = 1

function cborHead(major: number, n: number): Buffer {
  if (n < 24) return Buffer.of((major << 5) | n)
  if (n < 0x100) return Buffer.of((major << 5) | 24, n)
  if (n < 0x10000) {
    const b = Buffer.alloc(3)
    b[0] = (major << 5) | 25
    b.writeUInt16BE(n, 1)
    return b
  }
  const b = Buffer.alloc(5)
  b[0] = (major << 5) | 26
  b.writeUInt32BE(n, 1)
  return b
}

function encodeCbor(v: Cbor): Buffer {
  switch (v.kind) {
    case 'int':
      return v.value >= 0 ? cborHead(0, v.value) : cborHead(1, -1 - v.value)
    case 'bytes':
      return Buffer.concat([cborHead(2, v.value.length), v.value])
    case 'text': {
      const utf8 = Buffer.from(v.value, 'utf8')
      return Buffer.concat([cborHead(3, utf8.length), utf8])
    }
    case 'map':
      return Buffer.concat([
        cborHead(5, v.entries.length),
        ...v.entries.flatMap(([k, val]) => [encodeCbor(k), encodeCbor(val)]),
      ])
    default:
      return assertNeverCbor(v)
  }
}

function assertNeverCbor(v: never): never {
  throw new Error(`prove-webauthn-mint: unhandled CBOR node ${JSON.stringify(v)}`)
}

const int = (value: number): Cbor => ({ kind: 'int', value })
const bytes = (value: Uint8Array): Cbor => ({ kind: 'bytes', value })
const text = (value: string): Cbor => ({ kind: 'text', value })

/** HMAC-SHA256 expansion of the seed under a domain label; rejection-samples the scalar into `[1, n-1]`. */
function seededScalar(seed: Uint8Array): Buffer {
  for (let counter = 0; ; counter++) {
    const d = createHmac('sha256', seed).update(`kovo.webauthn.p256.d.${counter}`).digest()
    const k = BigInt(`0x${d.toString('hex')}`)
    if (k > 0n && k < P256_ORDER) return d
  }
}

function keyMaterialOf(source: WebauthnKeySource): { d: Buffer; credentialId: Buffer } {
  switch (source.kind) {
    case 'host_random': {
      const ecdh = createECDH('prime256v1')
      ecdh.generateKeys()
      return { d: ecdh.getPrivateKey(), credentialId: randomBytes(CREDENTIAL_ID_BYTES) }
    }
    case 'seeded': {
      if (source.seed.length === 0)
        throw new Error('prove-webauthn-mint: seeded key source needs non-empty seed bytes')
      const credentialId = createHmac('sha256', source.seed)
        .update('kovo.webauthn.credential_id')
        .digest()
      return { d: seededScalar(source.seed), credentialId }
    }
    default:
      return assertNeverSource(source)
  }
}

function assertNeverSource(v: never): never {
  throw new Error(`prove-webauthn-mint: unhandled key source ${JSON.stringify(v)}`)
}

function clientDataOf(type: 'webauthn.create' | 'webauthn.get', c: WebauthnCeremony): Buffer {
  const challenge = Buffer.from(c.challenge).toString('base64url')
  return Buffer.from(
    JSON.stringify({ type, challenge, origin: c.origin, crossOrigin: false }),
    'utf8',
  )
}

function authDataHead(rpId: string, flags: number, signCount: number): Buffer {
  const head = Buffer.alloc(SCALAR_BYTES + 5)
  createHash('sha256').update(rpId, 'utf8').digest().copy(head, 0)
  head[SCALAR_BYTES] = flags
  head.writeUInt32BE(signCount, SCALAR_BYTES + 1)
  return head
}

/**
 * Mint one P-256 passkey credential. `counters.onCounter` receives `coding_prove.mint.webauthn_keypair` per mint.
 */
export function mintWebauthnCredential(
  source: WebauthnKeySource,
  counters: Pick<ProveHostCore, 'onCounter'>,
): WebauthnCredential {
  const { d, credentialId } = keyMaterialOf(source)
  const ecdh = createECDH('prime256v1')
  ecdh.setPrivateKey(d)
  const point = ecdh.getPublicKey(null, 'uncompressed')
  const x = point.subarray(1, 1 + SCALAR_BYTES)
  const y = point.subarray(1 + SCALAR_BYTES)
  const jwk = { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') }
  const privateKey = createPrivateKey({
    key: { ...jwk, d: d.toString('base64url') },
    format: 'jwk',
  })
  const publicKey = createPublicKey({ key: jwk, format: 'jwk' })
  const cosePublicKey = encodeCbor({
    kind: 'map',
    entries: [
      [int(1), int(COSE_KTY_EC2)],
      [int(3), int(COSE_ALG_ES256)],
      [int(-1), int(COSE_CRV_P256)],
      [int(-2), bytes(x)],
      [int(-3), bytes(y)],
    ],
  })
  let signCount = 0
  counters.onCounter?.('coding_prove.mint.webauthn_keypair')

  const attest = (ceremony: WebauthnCeremony): WebauthnAttestation => {
    const idLen = Buffer.alloc(2)
    idLen.writeUInt16BE(credentialId.length, 0)
    const authenticatorData = Buffer.concat([
      authDataHead(ceremony.rpId, FLAG_UP | FLAG_UV | FLAG_AT, signCount),
      AAGUID_NONE,
      idLen,
      credentialId,
      cosePublicKey,
    ])
    const attestationObject = encodeCbor({
      kind: 'map',
      entries: [
        [text('fmt'), text('none')],
        [text('attStmt'), { kind: 'map', entries: [] }],
        [text('authData'), bytes(authenticatorData)],
      ],
    })
    return {
      clientDataJSON: clientDataOf('webauthn.create', ceremony),
      attestationObject,
      authenticatorData,
    }
  }

  const assert = (ceremony: WebauthnCeremony): WebauthnAssertion => {
    signCount += 1
    const clientDataJSON = clientDataOf('webauthn.get', ceremony)
    const authenticatorData = authDataHead(ceremony.rpId, FLAG_UP | FLAG_UV, signCount)
    const signed = Buffer.concat([
      authenticatorData,
      createHash('sha256').update(clientDataJSON).digest(),
    ])
    const signature = sign('sha256', signed, { key: privateKey, dsaEncoding: 'der' })
    return { clientDataJSON, authenticatorData, signature, signCount }
  }

  return {
    credentialId,
    credentialIdB64u: credentialId.toString('base64url'),
    cosePublicKey,
    publicKey,
    attest,
    assert,
  }
}
