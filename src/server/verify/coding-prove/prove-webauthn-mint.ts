/**
 * Host-minted WebAuthn passkey credentials (`layer: verify`, C104a W0-C2): a pure `node:crypto` ECDSA P-256 keypair
 * (COSE alg ES256) with the authenticator side of a `none`-attestation registration and of signed assertions, so an
 * isolated persona can enroll and use a passkey without a third-party authenticator. The private key never leaves the
 * returned credential: callers get the COSE public key, the attestation object, and per-ceremony clientDataJSON +
 * authenticatorData + DER signature over `authenticatorData || SHA-256(clientDataJSON)` (WebAuthn L2 §6.3.3).
 *
 * Key source is an explicit ADT: `host_random` (live custody) or `seeded` (deterministic, replayable from a recorded
 * seed). The sign counter is per credential and strictly increasing; each mint emits
 * `coding_prove.mint.webauthn_keypair`. {@link mintRoundPasskey} is the script's view of one: the ceremonies' JSON alone,
 * every host-made string of it recorded on the round's {@link WebauthnMintRecord}.
 */
import {
  createECDH,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from 'node:crypto'
import { isUint8Array } from 'node:util/types'
import type { ProveHostCore } from './prove-host-core.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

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
  /** `assert` signed with a fresh unrelated P-256 key: a well-formed DER signature this credential never verifies. */
  readonly assertWithWrongKey: (ceremony: WebauthnCeremony) => WebauthnAssertion
}

/** One passkey of a round (`RoundState.webauthnMints`): its public identity and what the host emitted for it. */
export interface WebauthnMintRecord {
  readonly credentialIdB64u: string
  readonly cosePublicKeyB64u: string
  /**
   * Every base64url string the host made for the script. A `userHandle` is never one: the script or the target chose it,
   * and `get` only repeats it. A `clientDataJSON` embeds the caller's challenge, whose own origin it does not attest.
   */
  readonly emitted: Set<string>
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

  const signedBy = (key: KeyObject, ceremony: WebauthnCeremony): WebauthnAssertion => {
    signCount += 1
    const clientDataJSON = clientDataOf('webauthn.get', ceremony)
    const authenticatorData = authDataHead(ceremony.rpId, FLAG_UP | FLAG_UV, signCount)
    const signed = Buffer.concat([
      authenticatorData,
      createHash('sha256').update(clientDataJSON).digest(),
    ])
    const signature = sign('sha256', signed, { key, dsaEncoding: 'der' })
    return { clientDataJSON, authenticatorData, signature, signCount }
  }

  return {
    credentialId,
    credentialIdB64u: credentialId.toString('base64url'),
    cosePublicKey,
    publicKey,
    attest,
    assert: ceremony => signedBy(privateKey, ceremony),
    assertWithWrongKey: ceremony =>
      signedBy(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey, ceremony),
  }
}

/** What every credential JSON of the WebAuthn L3 `PublicKeyCredential.toJSON()` shape carries. */
interface PasskeyCredentialJson<R> {
  readonly id: string
  readonly rawId: string
  readonly type: 'public-key'
  readonly authenticatorAttachment: 'platform'
  readonly clientExtensionResults: Readonly<Record<string, never>>
  readonly response: R
}
/** WebAuthn L3 `RegistrationResponseJSON`. */
type PasskeyRegistrationJson = PasskeyCredentialJson<{
  readonly clientDataJSON: string
  readonly attestationObject: string
  readonly authenticatorData: string
  /** The public key as DER SubjectPublicKeyInfo. */
  readonly publicKey: string
  readonly publicKeyAlgorithm: number
  readonly transports: readonly string[]
}>
/** WebAuthn L3 `AuthenticationResponseJSON`. */
type PasskeyAssertionJson = PasskeyCredentialJson<{
  readonly clientDataJSON: string
  readonly authenticatorData: string
  readonly signature: string
  readonly userHandle?: string
}>

/** `kovo.mint('webauthnKeypair')`: public data and the two ceremonies; the private key stays in the host closure. */
export interface RoundPasskey {
  readonly id: string
  readonly create: (options: unknown) => PasskeyRegistrationJson
  readonly get: (options: unknown) => PasskeyAssertionJson
  /** Host test extension, not a WebAuthn method: `get` signed with a wrong key, the negative control of a sign-in. */
  readonly tamperedGet: (options: unknown) => PasskeyAssertionJson
}

const PASSKEY_USAGE =
  "const passkey = kovo.mint('webauthnKeypair'); passkey.create(creationOptionsJson) | passkey.get(requestOptionsJson) | " +
  "passkey.tamperedGet(requestOptionsJson) (each needs the target's `challenge`: base64url or a Uint8Array)"

const passkeyMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.mint("webauthnKeypair"): ${problem}`, PASSKEY_USAGE)

/** `raw` as a plain record; the `{ publicKey: options }` wrapper of `navigator.credentials` is unwrapped. */
function ceremonyOptionsOf(raw: unknown): Readonly<Record<string, unknown>> {
  const record = (v: unknown): v is Readonly<Record<string, unknown>> =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
  if (!record(raw)) throw passkeyMisuse('options must be the options JSON the target served')
  return record(raw['publicKey']) ? raw['publicKey'] : raw
}

/** The optional string `value` (`undefined`: absent). */
function optionalText(value: unknown, name: string): string | undefined {
  if (value === undefined || (typeof value === 'string' && value.length > 0)) return value
  throw passkeyMisuse(`${name} must be a non-empty string`)
}

/** The bytes of `options.challenge`: base64url text (padded or not), or the bytes themselves. */
function challengeOf(raw: unknown): Uint8Array {
  if (isUint8Array(raw) && raw.length > 0) return raw
  const [text] = typeof raw === 'string' ? raw.split('=') : []
  const challenge = Buffer.from(text ?? '', 'base64url')
  // `Buffer` skips what it cannot decode, so only a text it spells back the same way was base64url.
  if (challenge.length === 0 || challenge.toString('base64url') !== text)
    throw passkeyMisuse('options.challenge must be a base64url string or a non-empty Uint8Array')
  return challenge
}

/** Mint one passkey for the round's script, its ceremonies bound to the run's target origin. */
export function mintRoundPasskey(
  core: Pick<ProveHostCore, 'onCounter' | 'targetOrigin'>,
  round: { readonly webauthnMints: WebauthnMintRecord[] },
): RoundPasskey {
  const credential = mintWebauthnCredential({ kind: 'host_random' }, core)
  const { hostname, origin } = new URL(core.targetOrigin)
  const id = credential.credentialIdB64u
  const emitted = new Set([id])
  round.webauthnMints.push({
    credentialIdB64u: id,
    cosePublicKeyB64u: credential.cosePublicKey.toString('base64url'),
    emitted,
  })
  const emit = (made: Buffer): string => {
    const text = made.toString('base64url')
    emitted.add(text)
    return text
  }
  let userHandle: string | undefined
  const ceremonyOf = (
    options: Readonly<Record<string, unknown>>,
    rpId: unknown,
  ): WebauthnCeremony => ({
    rpId: optionalText(rpId, 'the relying party id') ?? hostname,
    origin,
    challenge: challengeOf(options['challenge']),
  })
  const credentialJson = <R>(response: R): PasskeyCredentialJson<R> => ({
    ...{ id, rawId: id, type: 'public-key', authenticatorAttachment: 'platform' },
    ...{ clientExtensionResults: {}, response },
  })
  const signIn = (
    raw: unknown,
    signer: (ceremony: WebauthnCeremony) => WebauthnAssertion,
  ): PasskeyAssertionJson => {
    const options = ceremonyOptionsOf(raw)
    const signed = signer(ceremonyOf(options, options['rpId']))
    return credentialJson({
      clientDataJSON: emit(signed.clientDataJSON),
      authenticatorData: emit(signed.authenticatorData),
      signature: emit(signed.signature),
      ...(userHandle === undefined ? {} : { userHandle }),
    })
  }
  return {
    id,
    create: raw => {
      const options = ceremonyOptionsOf(raw)
      const rp = options['rp'] as { readonly id?: unknown } | null | undefined
      const user = options['user'] as { readonly id?: unknown } | null | undefined
      const ceremony = ceremonyOf(options, rp?.id)
      const handle = user?.id
      userHandle = isUint8Array(handle)
        ? Buffer.from(handle).toString('base64url')
        : optionalText(handle, 'user.id')
      const made = credential.attest(ceremony)
      return credentialJson({
        clientDataJSON: emit(made.clientDataJSON),
        attestationObject: emit(made.attestationObject),
        authenticatorData: emit(made.authenticatorData),
        publicKey: emit(credential.publicKey.export({ type: 'spki', format: 'der' })),
        publicKeyAlgorithm: COSE_ALG_ES256,
        transports: ['internal'],
      })
    },
    get: raw => signIn(raw, credential.assert),
    tamperedGet: raw => signIn(raw, credential.assertWithWrongKey),
  }
}
