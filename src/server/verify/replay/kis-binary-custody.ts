/**
 * KIS sanitization of a witnessed exchange's binary response custody (W0-A). Raw bytes are never rewritten: redacting
 * a secret inside a ZIP / PDF changes its bytes without fixing its CRCs / offsets, and a secret inside a deflated
 * archive member is invisible to a scan of the raw bytes. Instead the canary-shielded `redact()` detector runs over a
 * byte-exact Latin-1 view (a read-only search view, never written back) of the raw bytes AND of every ZIP / gzip / tar
 * member the shared `core/http` codecs open (`archive-member-bytes.ts`, nested archives included); any hit, or any
 * archive the scan cannot fully open (an unparseable ZIP included), withholds the bytes (`withheld` custody: an empty
 * prefix flagged cut), so the capsule carries no secret byte and the seal reads the body as cut (fail closed). Clean
 * bytes stay byte-identical. Pure, zero I/O.
 */
import { archiveMemberBytes } from '../../core/http/archive-member-bytes.ts'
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

const secretBearing = (view: Uint8Array, keep: readonly string[]): boolean => {
  const text = Buffer.from(view.buffer, view.byteOffset, view.byteLength).toString('latin1')
  return redactKeepingCanaries(text, keep) !== text
}

/**
 * Whether `bytes` may persist verbatim: neither the raw bytes nor any (nested) archive member carries a secret, and
 * every archive they open as was read whole. `false` = withhold them (never rewrite them).
 */
export function kisBytesSecretFree(bytes: Uint8Array, keep: readonly string[]): boolean {
  if (secretBearing(bytes, keep)) return false
  const members = archiveMemberBytes(bytes, KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES)
  return members.kind === 'members' && !members.views.some(v => secretBearing(v, keep))
}

/**
 * Sanitized binary custody: byte-identical when {@link kisBytesSecretFree}, else `withheld` (so is a custody without
 * its boolean cut flag). A recorded cut prefix stays cut either way.
 */
export function sanitizeKisBinaryCustody(
  base64: string,
  truncated: unknown,
  keep: readonly string[],
): KisBinaryCustody {
  if (typeof truncated !== 'boolean') return WITHHELD
  if (!kisBytesSecretFree(Buffer.from(base64, 'base64'), keep)) return WITHHELD
  return { responseBodyBase64: base64, responseBodyTruncated: truncated }
}
