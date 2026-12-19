/**
 * Host-attested binary / ZIP upload canary custody (`binaryUploadCanariesCarried`) for the `missing_authentication`
 * (`CWE-306`) PRG persistence witness (`causal/anon-read-entitlement.ts`). Pure, sync, zero I/O.
 *
 * A binary request body (a multipart file part or a raw `bodyBase64` body) is recorded only as a content digest, so the
 * kernel never reads its bytes. The host, which still holds the sent bytes, parses them once (a strict ZIP through the
 * shared kernel directory parser, every member CRC- and size-checked; any other payload byte-for-byte) and stamps:
 *   - `scanned`: the whole high-entropy host canaries the bytes carry (a probe may cite them as its sent canary) and
 *     the digest of every {@link CANARY_WINDOW_CHARS}-char window of every canary-alphabet run (another exchange whose
 *     upload holds any window of a canary could have planted it: the plant check reads these, never the bytes);
 *   - `opaque`: the bytes could not be read whole (a ZIP signature that does not parse as one strict archive: truncated,
 *     spoofed or malformed; an encrypted / unknown-method / corrupt member; a registered inflate or window ceiling). An
 *     opaque upload carries no canary and may have planted any canary (fail closed both ways).
 * The attestation is host data read from the transcript; any shape this module does not recognize reads as `opaque`.
 */
import { createHash } from 'node:crypto'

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

/** Host attestation of one exchange's binary upload payloads; absent on an exchange that sent no binary payload. */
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

/** The transports' binary payload digest grammar (`sha256:<hex> bytes:<n>`): every digest-only body record carries it. */
// @syntactic-regex: wire-grammar
const HOST_BINARY_DIGEST_RE = /sha256:[0-9a-f]{64} bytes:\d+/

/**
 * The exchange's binary upload could have planted the canary whose random body is `canaryBody`: any window of it is
 * among the attested window digests, or the upload is not `scanned` (opaque / unrecognized). With no attestation, a
 * request plane (`requestText`) still holding a digest-only binary payload hid bytes nobody attested (a recording from
 * before the stamp): it may have planted any canary (fail closed). Otherwise no binary payload was sent.
 */
export function binaryUploadPlants(
  attestation: unknown,
  canaryBody: string,
  requestText: string,
): boolean {
  if (attestation === undefined) return HOST_BINARY_DIGEST_RE.test(requestText)
  const scanned = scannedOf(attestation)
  if (scanned === null) return true
  const digests = new Set(scanned.windowDigests)
  for (let i = 0; i + CANARY_WINDOW_CHARS <= canaryBody.length; i++)
    if (digests.has(canaryWindowDigest(canaryBody.slice(i, i + CANARY_WINDOW_CHARS)))) return true
  return false
}
