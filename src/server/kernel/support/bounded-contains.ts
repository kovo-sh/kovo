/** Boundary-checked substring search over id-shaped text (pure). */
const ID_CHAR_RE = /[A-Za-z0-9_-]/
/** Boundary-checked `needle` search (no dynamic regex). */
export function boundedContains(hay: string, needle: string): boolean {
  let from = 0
  for (;;) {
    const i = hay.indexOf(needle, from)
    if (i < 0) return false
    if (!ID_CHAR_RE.test(hay[i - 1] ?? ' ') && !ID_CHAR_RE.test(hay[i + needle.length] ?? ' '))
      return true
    from = i + 1
  }
}
