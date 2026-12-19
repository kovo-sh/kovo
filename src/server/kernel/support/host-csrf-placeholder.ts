/**
 * The host broker CSRF scrub placeholder (`[redacted:csrf:<session>:<name>#sha256-<64 lowercase hex>]`,
 * `boundary/transport/broker-csrf-attestation.ts`): host-issued anti-forgery material, never target data. Pure,
 * zero-regex structural read shared by the k2 causal layer (`causal/principal-echo.ts`) and the k3 oracles.
 */

/** Every placeholder opens with this literal (the session and carrier name follow, `:`-separated). */
export const HOST_CSRF_PLACEHOLDER_OPEN = '[redacted:csrf:'
/** The digest mark between the label and the 64 lowercase hex digest. */
export const HOST_CSRF_DIGEST_MARK = '#sha256-'
const HEX_DIGEST_CHARS = 64

/** A case-exact leaf that is exactly a host broker CSRF scrub placeholder. */
export function isHostCsrfScrubDigest(v: string): boolean {
  const prefix = HOST_CSRF_PLACEHOLDER_OPEN,
    sep = v.lastIndexOf(HOST_CSRF_DIGEST_MARK)
  if (!v.startsWith(prefix) || !v.endsWith(']') || sep < prefix.length) return false
  if (v.slice(prefix.length, sep).indexOf(']') >= 0) return false
  const hex = v.slice(sep + HOST_CSRF_DIGEST_MARK.length, v.length - 1)
  if (hex.length !== HEX_DIGEST_CHARS) return false
  for (let k = 0; k < hex.length; k++) {
    const c = hex.charCodeAt(k)
    if (!(c >= 48 && c <= 57) && !(c >= 97 && c <= 102)) return false
  }
  return true
}
