/**
 * The one matcher of private names (audited apps, benchmark targets) in text: the public leak check
 * (check-no-oss-vuln-leaks.mts, which ships hashes) and the push guard (public-push-guard.mts, which reads the names from
 * a file outside the repository) match a word the same way. The list format is `readNameList`.
 */
import { createHash } from 'node:crypto'

/** Public, fixed salt: the hashes only hide the target list from casual reading, not from a dictionary probe. */
const SALT = 'kovo-oss-leak-guard-v1:'

/** Salted SHA-256 (first 16 hex chars): the authoritative target-token test. */
export function tokenHash(token: string): string {
  return createHash('sha256')
    .update(SALT + token)
    .digest('hex')
    .slice(0, 16)
}

/**
 * Polynomial rolling hash mod 2^32 of a lowercased token: a cheap prefilter in front of `tokenHash`. It composes, so
 * the scanner derives an n-gram's value from its parts: `poly(a + '-' + b) = (poly(a) * B + '-') * B^len(b) + poly(b)`.
 */
const POLY_BASE = 0x01000193
const DASH = 45
const lower = (c: number): number => (c >= 65 && c <= 90 ? c + 32 : c)
export function tokenPoly(token: string): number {
  let h = 0
  for (let i = 0; i < token.length; i++)
    h = (Math.imul(h, POLY_BASE) + lower(token.charCodeAt(i))) >>> 0
  return h
}

/** Normalized name: ASCII alnum runs, split again at each lower/digit-to-upper camelCase step, lowercased, `-`-joined. */
function normalizeName(name: string): string {
  return name
    .split(/[^A-Za-z0-9]+/)
    .flatMap(run => run.split(/(?<=[a-z0-9])(?=[A-Z])/))
    .filter(Boolean)
    .join('-')
    .toLowerCase()
}

/** Char class: 0 other, 1 lowercase/digit, 2 uppercase, 3 `-`/`_`/`.`/space joint. */
const CHAR_CLASS = new Uint8Array(128)
for (let c = 0; c < 128; c++)
  CHAR_CLASS[c] =
    (c >= 97 && c <= 122) || (c >= 48 && c <= 57)
      ? 1
      : c >= 65 && c <= 90
        ? 2
        : c === 45 || c === 95 || c === 46 || c === 32
          ? 3
          : 0
const PREFILTER_BITS = 16

export interface NameTargets {
  readonly poly: ReadonlySet<number>
  readonly sha: ReadonlySet<string>
  /** Parts of the longest target: so many neighbouring words are joined. */
  readonly parts: number
}
/** Every target token in a byte buffer, with its byte offset. */
export type NameMatcher = (
  bytes: Uint8Array,
) => Array<{ readonly token: string; readonly index: number }>

/**
 * Word parts are maximal ASCII alnum runs, split again at each lower/digit-to-upper camelCase step (`doneTick` is
 * `done` + `tick`; `GHub` stays whole). Consecutive parts chain across one `-`/`_`/`.`/space joint or a camelCase step;
 * every chain n-gram of up to `targets.parts` parts, `-`-joined and lowercased, is a candidate token, so words joined by
 * a space only ever match a name that is listed in more than one part. One closure-free pass over raw bytes (non-ASCII
 * bytes are separators); a candidate allocates only after the prefilter bitmap and the poly set both hit, and
 * `tokenHash` confirms each spelling once per buffer.
 */
export function nameMatcher(targets: NameTargets): NameMatcher {
  const bitmap = new Uint8Array(1 << (PREFILTER_BITS - 3))
  const mask = (1 << PREFILTER_BITS) - 1
  for (const h of targets.poly) bitmap[(h & mask) >>> 3]! |= 1 << (h & 7)
  const slots = targets.parts
  return bytes => {
    const out: Array<{ token: string; index: number }> = []
    /** Spelling -> its token when it is a target, else null. */
    const decided = new Map<string, string | null>()
    const confirm = (start: number, end: number) => {
      const spelling = Buffer.from(bytes.buffer, bytes.byteOffset + start, end - start).toString(
        'latin1',
      )
      let token = decided.get(spelling)
      if (token === undefined) {
        const name = normalizeName(spelling)
        token = targets.sha.has(tokenHash(name)) ? name : null
        decided.set(spelling, token)
      }
      if (token !== null) out.push({ token, index: start })
    }
    // grams[k] / starts[k]: poly and start of the last k chained parts; ph/pp/ps: the open part's poly, B^len, start.
    const grams = new Uint32Array(slots + 1)
    const starts = new Uint32Array(slots + 1)
    let chain = 0
    let ph = 0
    let pp = 1
    let ps = -1
    const n = bytes.length
    for (let i = 0; i <= n; i++) {
      const c = i < n ? bytes[i]! : 0
      const cls = c < 128 ? CHAR_CLASS[c]! : 0
      const alnum = cls === 1 || cls === 2
      const camel = alnum && ps !== -1 && cls === 2 && CHAR_CLASS[bytes[i - 1]!] === 1
      if (ps !== -1 && (!alnum || camel)) {
        // Close the open part [ps, i) and test every n-gram ending here.
        if (chain < slots) chain++
        for (let k = chain; k > 1; k--) {
          grams[k] = Math.imul(Math.imul(grams[k - 1]!, POLY_BASE) + DASH, pp) + ph
          starts[k] = starts[k - 1]!
        }
        grams[1] = ph
        starts[1] = ps
        for (let k = 1; k <= chain; k++) {
          const h = grams[k]!
          if ((bitmap[(h & mask) >>> 3]! & (1 << (h & 7))) !== 0 && targets.poly.has(h))
            confirm(starts[k]!, i)
        }
        ps = -1
        // Only a single joint followed by alnum (or a camelCase step) keeps the chain.
        if (!camel) {
          const next = i + 1 < n ? bytes[i + 1]! : 0
          if (!(cls === 3 && next < 128 && CHAR_CLASS[next]! !== 0 && CHAR_CLASS[next]! !== 3))
            chain = 0
        }
      } else if (!alnum) chain = 0
      if (alnum) {
        if (ps === -1) {
          ps = i
          ph = 0
          pp = 1
        }
        ph = (Math.imul(ph, POLY_BASE) + (cls === 2 ? c + 32 : c)) >>> 0
        pp = Math.imul(pp, POLY_BASE) >>> 0
      }
    }
    return out
  }
}

/** 1-based line of a byte offset in `bytes`; the text is read for its line ends once, at the first question. */
export function lineFinder(bytes: Uint8Array): (index: number) => number {
  let ends: number[] | null = null
  return index => {
    if (ends === null) {
      ends = []
      for (let i = bytes.indexOf(10); i !== -1; i = bytes.indexOf(10, i + 1)) ends.push(i)
    }
    let [low, high] = [0, ends.length]
    while (low < high) {
      const mid = (low + high) >>> 1
      if (ends[mid]! < index) low = mid + 1
      else high = mid
    }
    return low + 1
  }
}

/** Generated lists of public package names and domains: a private app name there is somebody else's package. */
export const NAME_EXEMPT_PATH = [
  /(?:^|\/)public-suffix-list\.ts$/,
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|uv\.lock|poetry\.lock)$/,
  /(?:^|\/)(?:Gemfile\.lock|composer\.lock|Cargo\.lock|go\.sum|mix\.lock|Pipfile\.lock)$/,
]

const COMMON = 'common:'

/** One private name as the tokens it is matched by: its `-`-joined parts and, when multi-part, their compact join. */
export interface PrivateName {
  readonly tokens: readonly string[]
  /** Also a plain English word (`common: <name>` in the list). */
  readonly common: boolean
}

/** One name per line; blank lines and `#` comments are skipped; `common: ` before a name marks a plain English word. */
export function readNameList(text: string): PrivateName[] {
  return text
    .split('\n')
    .map(l => l.trim())
    .filter(l => l !== '' && !l.startsWith('#'))
    .map(l => {
      const common = l.startsWith(COMMON)
      const name = normalizeName(common ? l.slice(COMMON.length) : l)
      return { tokens: name.includes('-') ? [name, name.replaceAll('-', '')] : [name], common }
    })
    .filter(n => n.tokens[0] !== '')
}

/** What the matcher looks for, of these tokens alone. */
export function targetsOfTokens(tokens: Iterable<string>): NameTargets {
  const all = [...tokens]
  const parts = all.reduce((most, t) => Math.max(most, t.split('-').length), 1)
  return { poly: new Set(all.map(tokenPoly)), sha: new Set(all.map(tokenHash)), parts }
}

/** The matcher of these tokens alone. */
export const tokenMatcher = (tokens: Iterable<string>): NameMatcher =>
  nameMatcher(targetsOfTokens(tokens))
