/**
 * Host producer of `binaryUploadCanariesCarried` (`layer: verify`): the transport that still holds a request's binary
 * upload bytes (multipart file parts / raw `bodyBase64`) attests what they carry before the fact log records them as a
 * content digest only. Never model-claimed: the bytes are the ones the broker sent.
 *
 * A wire body naming any ZIP record signature must parse as ONE strict archive through the shared directory parser
 * (`parseZipDirectory`), every member stored or deflated, unencrypted, and its inflated bytes exactly the directory's
 * size and CRC-32; otherwise (truncated, spoofed `PK` header, malformed, encrypted / unknown method, corrupt, or past
 * the registered inflate / window ceilings) the upload is `opaque` (fail closed). A `scanned` upload stamps the whole
 * host canaries of every byte view (raw bytes, member names, member contents) and the digest of every canary-alphabet
 * window of each view's decoded spellings (the kernel's own `decodedPlaneSpellings`), never the bytes themselves. It
 * also stamps every one of THIS round's host-minted formatted (`@kovo-mint.invalid` email / url) and ledger (`slug` /
 * `uuid`) canaries (`roundMints`, the round's host canary ledger plaintexts) a view carries as a whole token: a value
 * the round never minted is never attested, however mint-shaped (the kernel re-checks it against `hostMints`).
 */
import { inflateRawSync } from 'node:zlib'
import { isHighEntropyTenancyCanary } from '../../../kernel/support/value-provenance.ts'
import {
  CANARY_WINDOW_CHARS,
  canaryWindowDigest,
  type BinaryUploadCanariesCarried,
  type BinaryUploadOpaqueReason,
} from '../../../kernel/support/missing-authentication-binary-upload.ts'
import { decodedPlaneSpellings } from '../../../kernel/causal/anon-read-entitlement.ts'
import { containsToken } from '../../../kernel/support/missing-authentication-anon-carriers.ts'
import { crc32 } from '../../../core/http/inflate.ts'
import {
  parseZipDirectory,
  strictUtf8,
  type ZipDirectoryEntry,
} from '../../../core/http/zip-directory.ts'
import {
  BINARY_UPLOAD_INFLATE_MAX_BYTES,
  BINARY_UPLOAD_WINDOW_DIGESTS_MAX,
} from '../../../run-safety-budgets.ts'

const ZIP_STORED = 0
const ZIP_DEFLATE = 8
const ZIP_FLAG_ENCRYPTED = 0x0001
/** Every ZIP record signature (`PK` + record kind): local / central / EOCD / ZIP64 EOCD / ZIP64 locator / data descriptor. */
const ZIP_SIGNATURES: readonly Buffer[] = [
  [3, 4],
  [1, 2],
  [5, 6],
  [6, 6],
  [6, 7],
  [7, 8],
].map(([a, b]) => Buffer.from([0x50, 0x4b, a!, b!]))

class OpaqueUpload extends Error {
  readonly reason: BinaryUploadOpaqueReason
  constructor(reason: BinaryUploadOpaqueReason) {
    super(reason)
    this.reason = reason
  }
}

/** One member's exact bytes: stored or deflated, its length and CRC-32 equal to the directory's (else opaque). */
function memberBytes(bytes: Buffer, e: ZipDirectoryEntry, budget: { left: number }): Buffer {
  if ((e.flags & ZIP_FLAG_ENCRYPTED) !== 0) throw new OpaqueUpload('zip_member_encrypted')
  const raw = bytes.subarray(e.dataStart, e.dataEnd)
  let data = raw
  if (e.method === ZIP_DEFLATE) {
    if (e.usize > budget.left) throw new OpaqueUpload('inflate_budget_exceeded')
    try {
      // One byte past the declared size: a member inflating past it is corrupt (never silently cut).
      data = inflateRawSync(raw, { maxOutputLength: e.usize + 1 })
    } catch {
      throw new OpaqueUpload('zip_member_corrupt')
    }
  } else if (e.method !== ZIP_STORED) throw new OpaqueUpload('zip_member_method')
  if (data.length !== e.usize || crc32(data) !== e.crc) throw new OpaqueUpload('zip_member_corrupt')
  budget.left -= data.length
  return data
}

/** Every byte view a server could store from one wire body: the raw bytes, and each member's name and content. */
function payloadViews(bytes: Buffer, budget: { left: number }): Buffer[] {
  if (!ZIP_SIGNATURES.some(sig => bytes.includes(sig))) return [bytes]
  const dir = parseZipDirectory(bytes)
  if (!dir.ok) throw new OpaqueUpload('zip_malformed')
  return [
    bytes,
    ...dir.entries.flatMap(e => [Buffer.from(e.name, 'utf8'), memberBytes(bytes, e, budget)]),
  ]
}

/** Latin-1 (byte-exact) and, when valid, UTF-8 readings of one view. */
function viewTexts(view: Buffer): string[] {
  const latin1 = view.toString('latin1')
  const utf8 = strictUtf8(view)
  return utf8 === null || utf8 === latin1 ? [latin1] : [latin1, utf8]
}

/** `[a-z0-9_-]`: the lower-cased canary body alphabet. */
const inCanaryAlphabet = (c: number): boolean =>
  (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d

/** Maximal canary-alphabet runs of a lower-cased text long enough to hold one window. */
function windowRuns(text: string): string[] {
  const runs: string[] = []
  let start = 0
  for (let i = 0; i <= text.length; i++) {
    if (i < text.length && inCanaryAlphabet(text.charCodeAt(i))) continue
    if (i - start >= CANARY_WINDOW_CHARS) runs.push(text.slice(start, i))
    start = i + 1
  }
  return runs
}

/**
 * The host attestation of a request's binary upload wire bodies; `undefined` when it sent none (a text-only body).
 * `roundMints` is the sending prove round's host canary ledger (plaintexts; empty for a hop no prove round sent): only
 * those exact values are attested beside the `kovo_*` seed grammar. Throws only on a host defect (never on hostile
 * bytes: every structural doubt is `opaque`).
 */
export function attestBinaryUpload(
  payloads: readonly Uint8Array[],
  roundMints: readonly string[],
): BinaryUploadCanariesCarried | undefined {
  if (payloads.length === 0) return undefined
  const minted = [...new Set(roundMints)].filter(m => m.length > 0)
  const canaries = new Set<string>(),
    windows = new Set<string>(),
    budget = { left: BINARY_UPLOAD_INFLATE_MAX_BYTES }
  try {
    for (const p of payloads) {
      const bytes = Buffer.from(p.buffer, p.byteOffset, p.byteLength)
      for (const text of payloadViews(bytes, budget).flatMap(viewTexts)) {
        for (const t of text.split(/[^A-Za-z0-9_-]+/))
          if (isHighEntropyTenancyCanary(t)) canaries.add(t)
        for (const m of minted) if (containsToken(text, m)) canaries.add(m)
        for (const run of windowRuns(decodedPlaneSpellings(text, text))) {
          for (let i = 0; i + CANARY_WINDOW_CHARS <= run.length; i++) {
            windows.add(run.slice(i, i + CANARY_WINDOW_CHARS))
            if (windows.size > BINARY_UPLOAD_WINDOW_DIGESTS_MAX)
              throw new OpaqueUpload('window_budget_exceeded')
          }
        }
      }
    }
  } catch (e) {
    if (e instanceof OpaqueUpload) return Object.freeze({ kind: 'opaque', reason: e.reason })
    throw e
  }
  return Object.freeze({
    kind: 'scanned',
    canaries: Object.freeze([...canaries]),
    windowDigests: Object.freeze([...windows].map(canaryWindowDigest)),
  })
}
