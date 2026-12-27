/** The shared host canary marker grammar (`layer: kernel`; pure, sync, zero-RegExp). */

/** Host canary marker grammar: `kovo_` + a 2-letter kind (`rb` readback / `tc` taint canary) + `_` + 16..128 tail. */
const MARKER_STEM = 'kovo_'
const MARKER_TAIL_AT = MARKER_STEM.length + 3
const MARKER_TAIL_MIN = 16
const MARKER_TAIL_MAX = 128
const isMarkerCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95
/** `v` is exactly one host-minted canary token (grammar only; who submitted it is the caller's question). */
export function isHostMarkerToken(v: string): boolean {
  const kind = v.slice(MARKER_STEM.length, MARKER_TAIL_AT - 1)
  if (!v.startsWith(MARKER_STEM) || v.charAt(MARKER_TAIL_AT - 1) !== '_') return false
  if (kind !== 'rb' && kind !== 'tc') return false
  const tail = v.length - MARKER_TAIL_AT
  if (tail < MARKER_TAIL_MIN || tail > MARKER_TAIL_MAX) return false
  for (let i = MARKER_TAIL_AT; i < v.length; i++) if (!isMarkerCode(v.charCodeAt(i))) return false
  return true
}
