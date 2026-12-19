/**
 * KIS sanitization of a witnessed exchange's binary response custody (W0-A). Raw bytes are never rewritten: redacting
 * a secret inside a ZIP / PDF changes its bytes without fixing its CRCs / offsets, and a secret inside a deflated
 * archive member is invisible to a scan of the raw bytes. Instead the canary-shielded `redact()` detector runs over a
 * byte-exact Latin-1 view of the raw bytes AND of every inflated ZIP member; any hit, or any member the scan cannot
 * fully inflate, withholds the bytes (`withheld` custody: an empty prefix flagged cut), so the capsule carries no secret
 * byte and the seal reads the body as cut (fail closed). Clean bytes stay byte-identical. Pure, zero I/O.
 */
import { inflateRawSync } from 'node:zlib'
import { parseZipDirectory } from '../../kernel/support/zip-directory.ts'
import { KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES } from '../../run-safety-budgets.ts'
import { redactKeepingCanaries } from './kis-wire-fidelity.ts'

/** The persisted binary custody fields of one KIS wire exchange. */
export interface KisBinaryCustody {
  readonly responseBodyBase64: string
  readonly responseBodyTruncated: boolean
}

/** `withheld` custody: zero bytes held, flagged as a cut prefix (`decodeWireBodyCustody` -> `withheld`). */
const WITHHELD: KisBinaryCustody = Object.freeze({
  responseBodyBase64: '',
  responseBodyTruncated: true,
})

const ZIP_STORED = 0
const ZIP_DEFLATE = 8

type MemberScan =
  | { readonly kind: 'members'; readonly views: readonly Buffer[] }
  | { readonly kind: 'unscannable' }

/** Every ZIP member's uncompressed bytes (stored or deflated); `unscannable` when any member cannot be inflated whole. */
function archiveMembers(bytes: Buffer): MemberScan {
  const dir = parseZipDirectory(bytes)
  if (!dir.ok) return { kind: 'members', views: [] }
  const views: Buffer[] = []
  let budget = KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES
  for (const e of dir.entries) {
    const data = bytes.subarray(e.dataStart, e.dataEnd)
    if (e.method === ZIP_STORED) views.push(data)
    else if (e.method !== ZIP_DEFLATE || budget <= 0) return { kind: 'unscannable' }
    else {
      try {
        views.push(inflateRawSync(data, { maxOutputLength: budget }))
      } catch {
        // Corrupt stream or over the registered inflate ceiling: the member is unscanned, so withhold (fail closed).
        return { kind: 'unscannable' }
      }
    }
    budget -= views[views.length - 1]!.length
  }
  return { kind: 'members', views }
}

const secretBearing = (view: Buffer, keep: readonly string[]): boolean => {
  const text = view.toString('latin1')
  return redactKeepingCanaries(text, keep) !== text
}

/**
 * Sanitized binary custody: byte-identical when neither the raw bytes nor any inflated archive member carries a
 * secret, else `withheld` (so is a custody without its boolean cut flag). A recorded cut prefix stays cut either way.
 */
export function sanitizeKisBinaryCustody(
  base64: string,
  truncated: unknown,
  keep: readonly string[],
): KisBinaryCustody {
  if (typeof truncated !== 'boolean') return WITHHELD
  const bytes = Buffer.from(base64, 'base64')
  if (secretBearing(bytes, keep)) return WITHHELD
  const members = archiveMembers(bytes)
  if (members.kind === 'unscannable' || members.views.some(v => secretBearing(v, keep)))
    return WITHHELD
  return { responseBodyBase64: base64, responseBodyTruncated: truncated }
}
