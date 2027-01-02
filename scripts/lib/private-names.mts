/**
 * The one matcher of private names (audited apps, benchmark targets) in text: the public leak check
 * (check-no-oss-vuln-leaks.mts, which ships hashes) and the push guard (public-push-guard.mts, which reads the names from
 * a file outside the repository) match a word the same way. The list format is `readNameList`.
 */
import { createHash } from 'node:crypto'

/** Public, fixed salt: the hashes only hide the target list from casual reading, not from a dictionary probe. */
const SALT = 'kovo-oss-leak-guard-v1:'
/** Rolling-hash slots in the scanner (g1/g2/g3): a target token spans at most this many `-`-joined parts. */
const CHAIN_SLOTS = 3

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

/** Char class: 0 other, 1 lowercase/digit, 2 uppercase, 3 `-`/`_`/`.` joint. */
const CHAR_CLASS = new Uint8Array(128)
for (let c = 0; c < 128; c++)
  CHAR_CLASS[c] =
    (c >= 97 && c <= 122) || (c >= 48 && c <= 57)
      ? 1
      : c >= 65 && c <= 90
        ? 2
        : c === 45 || c === 95 || c === 46
          ? 3
          : 0
const PREFILTER_BITS = 16

export type NameTargets = { readonly poly: ReadonlySet<number>; readonly sha: ReadonlySet<string> }
/** Every target token in a byte buffer, with its byte offset. */
export type NameMatcher = (
  bytes: Uint8Array,
) => Array<{ readonly token: string; readonly index: number }>

/**
 * Word parts are maximal ASCII alnum runs, split again at each lower/digit-to-upper camelCase step (`doneTick` is
 * `done` + `tick`; `GHub` stays whole). Consecutive parts chain across one `-`/`_`/`.` joint or a camelCase step; every
 * chain n-gram of up to CHAIN_SLOTS (3) parts, `-`-joined and lowercased, is a candidate token. One closure-free
 * pass over raw bytes (non-ASCII bytes are separators); a candidate allocates only after the prefilter bitmap and the
 * poly set both hit, and `tokenHash` confirms it.
 */
export function nameMatcher(targets: NameTargets): NameMatcher {
  const bitmap = new Uint8Array(1 << (PREFILTER_BITS - 3))
  const mask = (1 << PREFILTER_BITS) - 1
  for (const h of targets.poly) bitmap[(h & mask) >>> 3]! |= 1 << (h & 7)
  const confirm = (
    bytes: Uint8Array,
    start: number,
    end: number,
    out: Array<{ token: string; index: number }>,
  ) => {
    const token = normalizeName(
      Buffer.from(bytes.buffer, bytes.byteOffset + start, end - start).toString('latin1'),
    )
    if (targets.sha.has(tokenHash(token))) out.push({ token, index: start })
  }
  return bytes => {
    const out: Array<{ token: string; index: number }> = []
    // g1/g2/g3: poly of the last 1/2/3 chained parts, s1/s2/s3 their starts; ph/pp/ps: the open part's poly, B^len, start.
    let chain = 0
    let g1 = 0
    let g2 = 0
    let g3 = 0
    let s1 = 0
    let s2 = 0
    let s3 = 0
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
        // Close the open part [ps, i) and test the 1/2/3-part n-grams ending here.
        if (chain >= 2) g3 = (Math.imul((Math.imul(g2, POLY_BASE) + DASH) >>> 0, pp) + ph) >>> 0
        if (chain >= 1) g2 = (Math.imul((Math.imul(g1, POLY_BASE) + DASH) >>> 0, pp) + ph) >>> 0
        g1 = ph
        s3 = s2
        s2 = s1
        s1 = ps
        if (chain < CHAIN_SLOTS) chain++
        if ((bitmap[(g1 & mask) >>> 3]! & (1 << (g1 & 7))) !== 0 && targets.poly.has(g1))
          confirm(bytes, s1, i, out)
        if (
          chain >= 2 &&
          (bitmap[(g2 & mask) >>> 3]! & (1 << (g2 & 7))) !== 0 &&
          targets.poly.has(g2)
        )
          confirm(bytes, s2, i, out)
        if (
          chain >= 3 &&
          (bitmap[(g3 & mask) >>> 3]! & (1 << (g3 & 7))) !== 0 &&
          targets.poly.has(g3)
        )
          confirm(bytes, s3, i, out)
        ps = -1
        // Only a single `-`/`_`/`.` joint followed by alnum (or a camelCase step) keeps the chain.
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

/** 1-based line of byte `index`. */
export function lineAt(bytes: Uint8Array, index: number): number {
  let line = 1
  for (let i = bytes.indexOf(10); i !== -1 && i < index; i = bytes.indexOf(10, i + 1)) line++
  return line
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

/** The matcher of these tokens alone. */
export const tokenMatcher = (tokens: Iterable<string>): NameMatcher => {
  const all = [...tokens]
  return nameMatcher({ poly: new Set(all.map(tokenPoly)), sha: new Set(all.map(tokenHash)) })
}
