/**
 * 4D-02: the one fail-closed percent-decoded needle search of the kernel's disclosure leaves (`layer: kernel`; pure,
 * sync, zero-I/O, zero-regex, zero-wordlist k2 support leaf).
 *
 * A whole-text `decodeURIComponent` throws on any literal `%` not followed by two hex digits (`10% off`,
 * `width:100%`), so a body carrying one benign bare `%` read as "may spell every secret" and poisoned every secret
 * baseline. This leaf decodes run by run instead, the way a WHATWG percent-decode reads the text: each maximal
 * contiguous run of `%XX` (`X` hex) is decoded as UTF-8 and a `%` before anything else stays literal. A `%XX` run
 * that is no valid UTF-8 (`%FF%C3%A9`, the overlong `%C0%AF`) fails the whole text closed: a partial or lossy decode
 * of it could hide the needle, so it is never ruled out. So does a legacy `%uHHHH` escape (`unescape`, which some
 * servers still decode): it has two readings, so it fails closed exactly as the whole-text decode it replaces did.
 */

/** ASCII hex digit (`0-9`, `A-F`, `a-f`). */
function isHex(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102)
}

/** `text[at]` opens a `%XX` escape (`%` then two hex digits). */
const opensEscape = (text: string, at: number): boolean =>
  text.charCodeAt(at) === 37 && isHex(text.charCodeAt(at + 1)) && isHex(text.charCodeAt(at + 2))

/** `text[at]` opens a legacy `%uHHHH` escape (either case of `u`). */
function opensLegacyEscape(text: string, at: number): boolean {
  const u = text.charCodeAt(at + 1)
  if (u !== 117 && u !== 85) return false
  for (let i = at + 2; i < at + 6; i += 1) if (!isHex(text.charCodeAt(i))) return false
  return true
}

/** One contiguous `%XX` run decoded as UTF-8 (`null`: the run's bytes are no valid UTF-8). */
function decodeRun(run: string): string | null {
  try {
    return decodeURIComponent(run)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/**
 * Every maximal `%XX` run of `text` decoded as UTF-8, every other character (a bare `%` included) kept verbatim
 * (`null`: some `%XX` run is invalid UTF-8, or a legacy `%uHHHH` escape is present). Equals `decodeURIComponent(text)`
 * whenever that one succeeds.
 */
function percentDecodeRuns(text: string): string | null {
  const parts: string[] = []
  let literalFrom = 0
  let at = text.indexOf('%')
  while (at >= 0) {
    let end = at
    while (opensEscape(text, end)) end += 3
    if (end === at) {
      if (opensLegacyEscape(text, at)) return null
      at = text.indexOf('%', at + 1)
      continue
    }
    const decoded = decodeRun(text.slice(at, end))
    if (decoded === null) return null
    parts.push(text.slice(literalFrom, at), decoded)
    literalFrom = end
    at = text.indexOf('%', end)
  }
  parts.push(text.slice(literalFrom))
  return parts.join('')
}

/**
 * `needle` in `text`, raw or run-level percent-decoded ({@link percentDecodeRuns}). `null`: an invalid UTF-8 `%XX`
 * run or a legacy `%uHHHH` escape never rules it out (callers read `null` as "may carry"); a benign bare `%` decides
 * `false` like any other text.
 */
export function textCarriesPercentDecoded(text: string, needle: string): boolean | null {
  if (text.includes(needle)) return true
  if (!text.includes('%')) return false
  const decoded = percentDecodeRuns(text)
  return decoded === null ? null : decoded.includes(needle)
}

const isAlnum = (c = ''): boolean => (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
/**
 * Whether `text` spells the folded key `needle`, raw or percent-decoded, quoted or bare, and not as a piece of a longer
 * word (`req-1` in `req-12`). An escape with no one reading may, and a text that still holds an escape (`\n`, a
 * twice-encoded `%252D`) shows no sure word before the needle.
 */
export function carriesAtAlnumEdge(text: string, needle: string): boolean {
  const decoded = percentDecodeRuns(text)
  if (decoded === null) return true
  return [text, decoded, decoded.replaceAll('"', '')].some(spelled => {
    const s = spelled.toLowerCase(),
      escaped = s.includes('\\') || s.includes('%')
    for (let at = s.indexOf(needle); at >= 0; at = s.indexOf(needle, at + 1)) {
      const inWord = !escaped && isAlnum(s[at - 1]) && isAlnum(needle[0])
      if (!inWord && !(isAlnum(needle.at(-1)) && isAlnum(s[at + needle.length]))) return true
    }
    return false
  })
}
