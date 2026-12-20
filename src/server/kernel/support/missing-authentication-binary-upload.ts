/**
 * Host-attested binary / ZIP upload canary custody (`binaryUploadCanariesCarried`) for the `missing_authentication`
 * (`CWE-306`) PRG persistence witness (`causal/anon-read-entitlement.ts`). Pure, sync, zero I/O.
 *
 * A binary request body (a multipart file part or a raw `bodyBase64` body) is recorded only as a content digest, so the
 * kernel never reads its bytes. The host, which still holds the sent bytes, parses them once (a strict ZIP through the
 * shared kernel directory parser, every member CRC- and size-checked; any other wire body byte-for-byte) and stamps:
 *   - `scanned`: the whole high-entropy host canaries the bytes carry (a probe may cite them as its sent canary) and
 *     the digest of every {@link CANARY_WINDOW_CHARS}-char window of every canary-alphabet run (another exchange whose
 *     upload holds any window of a canary could have planted it: the plant check reads these, never the bytes);
 *   - `opaque`: the bytes could not be read whole (a ZIP signature that does not parse as one strict archive: truncated,
 *     spoofed or malformed; an encrypted / unknown-method / corrupt member; a registered inflate or window ceiling). An
 *     opaque upload carries no canary and may have planted any canary (fail closed both ways).
 * The attestation is host data read from the transcript; any shape this module does not recognize reads as `opaque`.
 * c60-a1: the credential-carrier scans of the `missing_authentication` anonymity rules read a request body as its
 * observed text leaves ({@link carrierBodyOf}) and its digest-only file parts through the same attestation
 * ({@link binaryUploadMayCarry}: may the bytes carry a session / credential value), never the stand-in's spelling.
 */
import { createHash } from 'node:crypto'
import { decodeRecordedBody, observedCustodyText } from '../../core/http/body-observation.ts'
import { sealedBodyText } from './body-presence.ts'

/** Random-body window a planted canary is matched on (the text-plane and the binary-upload plant checks share it). */
export const CANARY_WINDOW_CHARS = 8

/** Hex width of one window digest (64 bits: a collision only ever reads as a plant, so it fails closed). */
const WINDOW_DIGEST_HEX_CHARS = 16

export type BinaryUploadOpaqueReason =
  | 'zip_malformed'
  | 'zip_member_encrypted'
  | 'zip_member_method'
  | 'zip_member_corrupt'
  | 'inflate_budget_exceeded'
  | 'window_budget_exceeded'

/** Host attestation of one exchange's binary upload bodies; absent on an exchange that sent no binary body. */
export type BinaryUploadCanariesCarried =
  | {
      readonly kind: 'scanned'
      readonly canaries: readonly string[]
      readonly windowDigests: readonly string[]
    }
  | { readonly kind: 'opaque'; readonly reason: BinaryUploadOpaqueReason }

/** Digest of one lower-cased canary-alphabet window (host stamps it, the kernel recomputes it per canary). */
export const canaryWindowDigest = (window: string): string =>
  createHash('sha256')
    .update(window.toLowerCase(), 'utf8')
    .digest('hex')
    .slice(0, WINDOW_DIGEST_HEX_CHARS)

const isStringList = (v: unknown): v is readonly string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

/** The `scanned` attestation, else `null` (opaque, or any shape the host never stamps: fail closed). */
function scannedOf(v: unknown): Extract<BinaryUploadCanariesCarried, { kind: 'scanned' }> | null {
  if (typeof v !== 'object' || v === null) return null
  const a = v as Record<string, unknown>
  if (a.kind !== 'scanned' || !isStringList(a.canaries) || !isStringList(a.windowDigests))
    return null
  return { kind: 'scanned', canaries: a.canaries, windowDigests: a.windowDigests }
}

/** Whole host canaries an exchange's binary upload carried: none when absent or not `scanned`. */
export function binaryUploadCanaries(attestation: unknown): readonly string[] {
  return scannedOf(attestation)?.canaries ?? []
}

/**
 * The exchange's binary upload could have planted the canary whose random body is `canaryBody`: any window of it is
 * among the attested window digests, or the upload is not `scanned` (opaque / unrecognized). With no attestation, a
 * request plane (`requestText`) still holding a digest-only binary body (or any leaf the one body primitive
 * `sealedBodyText` cannot read) hid bytes nobody attested (a recording from
 * before the stamp): it may have planted any canary (fail closed). Otherwise no binary body was sent.
 */
export function binaryUploadPlants(
  attestation: unknown,
  canaryBody: string,
  requestText: string,
): boolean {
  if (attestation === undefined) return sealedBodyText(requestText) === null
  const scanned = scannedOf(attestation)
  if (scanned === null) return true
  const digests = new Set(scanned.windowDigests)
  for (let i = 0; i + CANARY_WINDOW_CHARS <= canaryBody.length; i++)
    if (digests.has(canaryWindowDigest(canaryBody.slice(i, i + CANARY_WINDOW_CHARS)))) return true
  return false
}

/** `[a-z0-9_-]`: the lower-cased canary body alphabet the host window digests are taken over. */
const inCanaryAlphabet = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '_' || ch === '-'

/**
 * c60-a1: the exchange's binary upload bytes may carry `value` (a session / credential value a carrier scan looks for).
 * Fails closed (true) when the upload is not attested `scanned` (absent, `opaque`, unrecognized) or `value` holds no
 * {@link CANARY_WINDOW_CHARS}-char canary-alphabet window. Otherwise the bytes carry `value` only if they carry every
 * such window of it (each lies inside one canary-alphabet run of the lower-cased bytes, whose every window the host
 * digested), so one window missing from the attested digests proves the bytes never carry it.
 */
export function binaryUploadMayCarry(attestation: unknown, value: string): boolean {
  const scanned = scannedOf(attestation)
  if (scanned === null) return true
  const lower = value.toLowerCase(),
    digests = new Set(scanned.windowDigests)
  for (let i = 0, run = 0; i < lower.length; i++) {
    run = inCanaryAlphabet(lower[i]!) ? run + 1 : 0
    if (
      run >= CANARY_WINDOW_CHARS &&
      !digests.has(canaryWindowDigest(lower.slice(i + 1 - CANARY_WINDOW_CHARS, i + 1)))
    )
      return false
  }
  return true
}

/**
 * c60-a1: a recorded request body as the credential-carrier scans read it. `observed`: custody text the host observed
 * byte for byte (`observedCustodyText`: recorded bytes read verbatim). `hashed`: the observed text leaves beside
 * digest stand-in file parts (stand-ins dropped, never read as sent text; the hashed bytes are read only through
 * {@link binaryUploadMayCarry}). `unobserved`: no body custody, or a lossy leaf beside a stand-in (may carry anything).
 */
export type CarrierBody =
  | { readonly kind: 'observed'; readonly text: string }
  | { readonly kind: 'hashed'; readonly text: string }
  | { readonly kind: 'unobserved' }

const UNOBSERVED_CARRIER: CarrierBody = Object.freeze({ kind: 'unobserved' })

/** The carrier reading of a body's custody text (`null`: lost). Text leaves join with nothing: quote parity holds. */
export function carrierBodyOf(custody: string | null): CarrierBody {
  if (custody === null) return UNOBSERVED_CARRIER
  if (observedCustodyText(custody) !== null) return { kind: 'observed', text: custody }
  const obs = decodeRecordedBody(custody)
  let text = ''
  for (const leaf of obs.kind === 'parts' ? obs.parts : [obs]) {
    if (leaf.kind === 'text') text += leaf.text
    else if (leaf.kind !== 'digest') return UNOBSERVED_CARRIER
  }
  return { kind: 'hashed', text }
}

/** `body` may carry `value`: its observed text holds it, a hashed file part may ({@link binaryUploadMayCarry}), or unobserved. */
export function carrierBodyMayCarry(
  body: CarrierBody,
  attestation: unknown,
  value: string,
): boolean {
  if (body.kind === 'unobserved') return true
  return (
    body.text.includes(value) ||
    (body.kind === 'hashed' && binaryUploadMayCarry(attestation, value))
  )
}
