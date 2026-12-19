/**
 * Polarity-typed bounded plane decoding (C65 W0-K2).
 *
 * A plane (request text / response body) is searched in its raw form and in every decoded view reachable through
 * character escapes (URL / JSON / C / XML) and unwrapped base64 / hex runs, layer by layer. The search returns a
 * three-valued outcome: `found`, `absent` (every reachable view was searched), or `inconclusive` (a registered
 * ceiling stopped the search with views still unsearched). {@link planeWitnessed} collapses it per polarity:
 * `inconclusive` witnesses NEITHER presence NOR absence, so an exhausted decode can never pass an isolation
 * (absence) check nor mint a presence witness.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

// Kernel-local physical ceilings (the pure kernel may not import host budget modules; `run-safety-budgets.ts`
// registers them by name under C65 W0-K2). `tests/kernel-plane-decode-polarity.test.ts` pins both behaviorally.
// kovo-cap: physical:OOB_PLANE_DECODE_DEPTH — decode layers searched below the raw plane.
const KERNEL_PLANE_DECODE_MAX_DEPTH = 4
// kovo-cap: physical:OOB_PLANE_DECODE_BYTES — total chars of all views searched for one plane (OOM / CPU guard).
const KERNEL_PLANE_DECODE_MAX_BYTES = 8 * 1024 * 1024

export type PlaneDecodeCeiling = 'depth' | 'bytes'
/**
 * Encoded runs one decode layer unwraps. `secret`: runs that can carry a >= 16-byte secret (custody canaries).
 * `every`: every base64 / hex run of >= 2 chars, `=` padding anywhere in it included. A padded run decodes with all its
 * padding dropped (a lenient decoder) and as its padding-delimited pieces decoded and joined (a decoder restarting
 * after padding), and each `/`-delimited piece of a run decodes alone (a path segment), so a short, trimmed, glued-padding
 * or path-glued encoding of a value is read too (echo vetoes). A short hex run decodes whole only: hex has no delimiter
 * character, so its run is the token a server reads (a misaligned slice of `537` reading `7` is no spelling of it).
 */
export type PlaneRunFloor = 'secret' | 'every'
export type PlaneSearch =
  | { readonly kind: 'found'; readonly depth: number }
  | { readonly kind: 'absent'; readonly viewsSearched: number }
  | { readonly kind: 'inconclusive'; readonly ceiling: PlaneDecodeCeiling; readonly depth: number }
/** What the caller needs proven: the needle IS in the plane, or the needle is NOT in the plane. */
export type PlanePolarity = 'presence' | 'absence'

/** Numeric escapes: URL `%XX`, JSON `\\uXXXX`, C `\\xXX`, XML hex / decimal character references. */
const NUMERIC_ESCAPE_RE =
  /%([0-9a-f]{2})|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|&#x([0-9a-f]{1,6});?|&#(\d{1,7});?/gi
/** The numeric escapes plus the backslash / slash / quote escapes (group 6) that split an encoded run. */
const PEEL_ESCAPE_RE =
  /%([0-9a-f]{2})|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|&#x([0-9a-f]{1,6});?|&#(\d{1,7});?|\\([\\/"'])/gi
/** Shortest base64 run that can carry 16 raw bytes; hex runs carry >= 16 bytes. */
const BASE64_RUN_RE = /[A-Za-z0-9+/_-]{22,}/g
const HEX_RUN_RE = /[0-9a-f]{32,}/gi
const EVERY_BASE64_RUN_RE = /[A-Za-z0-9+/_=-]{2,}/g
const EVERY_HEX_RUN_RE = /[0-9a-f]{2,}/gi
/** Line breaks (raw or JSON-escaped) that wrap an encoded run (MIME / PEM style). */
const RUN_BREAK_RE = /\\[nr]|\s+/g

/** Every hex run (>= 32 hex chars, i.e. >= 16 bytes) of `s`, lowercased. */
export const hexRunsOf = (s: string): string[] => s.toLowerCase().match(HEX_RUN_RE) ?? []

const unescapeWith = (s: string, re: RegExp): string =>
  s.replace(re, (m: string, ...g: unknown[]) => {
    // Group 6 exists only in PEEL_ESCAPE_RE; in NUMERIC_ESCAPE_RE that slot is the match offset (a number).
    if (typeof g[5] === 'string') return g[5]
    const hex = g.slice(0, 4).find((x): x is string => typeof x === 'string')
    const code = hex !== undefined ? parseInt(hex, 16) : Number(g[4])
    return code <= 0x10ffff ? String.fromCodePoint(code) : m
  })

/**
 * One decode layer: character escapes (URL / JSON / C / XML), then every unwrapped base64 / hex run as latin1 bytes at
 * every alignment offset (a run absorbs adjacent `/`, `-`, or hex characters, e.g. a path prefix). Two unescape views:
 * numeric escapes only, and numeric plus backslash / slash / quote peeling (a doubly escaped plane peels one level per
 * layer). Keeping the numeric-only view makes every layer a superset of the numeric-only decoder, so peeling an
 * escaped backslash can never hide an escape the numeric pass would have decoded.
 */
function decodeLayer(s: string, floor: PlaneRunFloor): string[] {
  const unwrapped = s.replace(RUN_BREAK_RE, '')
  const dec = (r: string, enc: 'base64' | 'hex'): string => Buffer.from(r, enc).toString('latin1')
  const every = floor === 'every'
  const runs = (re: RegExp, enc: 'base64' | 'hex', align: number): string[] =>
    [...new Set((unwrapped.match(re) ?? []).flatMap(r => (every ? [r, ...r.split('/')] : [r])))]
      .filter(r => r.length > 1)
      .flatMap(r =>
        Array.from({ length: enc === 'hex' && r.length < 32 ? 1 : align }, (_, k) => {
          const pieces = r.split('=')
          return [
            dec(pieces.join('').slice(k), enc),
            pieces.map((p, i) => dec(i === 0 ? p.slice(k) : p, enc)).join(''),
          ]
        }).flat(),
      )
  return [
    unescapeWith(s, NUMERIC_ESCAPE_RE),
    unescapeWith(s, PEEL_ESCAPE_RE),
    ...runs(every ? EVERY_BASE64_RUN_RE : BASE64_RUN_RE, 'base64', 4),
    ...runs(every ? EVERY_HEX_RUN_RE : HEX_RUN_RE, 'hex', 2),
  ]
}

/** Breadth-first search of `plane` and its decoded views for a view `matches` accepts, within both ceilings. */
export function searchDecodedPlane(
  plane: string,
  matches: (view: string) => boolean,
  floor: PlaneRunFloor = 'secret',
): PlaneSearch {
  const seen = new Set<string>()
  let frontier = [plane]
  let bytes = 0
  for (let depth = 0; frontier.length > 0; depth++) {
    if (depth > KERNEL_PLANE_DECODE_MAX_DEPTH)
      return { kind: 'inconclusive', ceiling: 'depth', depth }
    for (const view of frontier) {
      bytes += view.length
      if (bytes > KERNEL_PLANE_DECODE_MAX_BYTES)
        return { kind: 'inconclusive', ceiling: 'bytes', depth }
      if (matches(view)) return { kind: 'found', depth }
      seen.add(view)
    }
    frontier = [...new Set(frontier.flatMap(v => decodeLayer(v, floor)))].filter(v => !seen.has(v))
  }
  return { kind: 'absent', viewsSearched: seen.size }
}

/** Polarity collapse: only a complete search witnesses absence; only a hit witnesses presence; exhaustion neither. */
export function planeWitnessed(search: PlaneSearch, polarity: PlanePolarity): boolean {
  switch (search.kind) {
    case 'found':
      return polarity === 'presence'
    case 'absent':
      return polarity === 'absence'
    case 'inconclusive':
      return false
  }
}

/** Every plane is proven free of the needle (complete decode, no hit); any hit or exhausted plane fails closed. */
export function planesWitnessAbsence(
  planes: readonly string[],
  matches: (view: string) => boolean,
  floor: PlaneRunFloor = 'secret',
): boolean {
  return planes.every(p => planeWitnessed(searchDecodedPlane(p, matches, floor), 'absence'))
}
