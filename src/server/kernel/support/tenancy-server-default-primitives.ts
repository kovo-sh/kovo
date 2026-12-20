/**
 * Audience-pair primitives (pure, vocabulary-free): enum shape, normalized keys, and matched-pair stripping. The legacy
 * C26 server-default walkers were retired with `serverDefaultedEnums` (c60-578ba1d0ca).
 */

/** Digit-free enum token. */
const ENUM_RE = /^[A-Za-z][A-Za-z_-]{0,47}$/
export const isEnumShaped = (v: string): boolean => ENUM_RE.test(v)
export const nk = (k: string): string => k.toLowerCase().replace(/[^a-z0-9]/g, '')
export const pk = (k: string, v: string): string => `${nk(k)}\u0000${v}`
export function stripWhere(n: unknown, drop: (k: string, v: unknown) => boolean, d = 0): unknown {
  if (d > 8 || !n || typeof n !== 'object') return n
  if (Array.isArray(n)) return n.map(x => stripWhere(x, drop, d + 1))
  return Object.fromEntries(
    Object.entries(n)
      .filter(([k, v]) => !drop(k, v))
      .map(([k, v]) => [k, stripWhere(v, drop, d + 1)]),
  )
}
