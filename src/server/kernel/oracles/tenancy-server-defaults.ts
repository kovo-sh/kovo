/**
 * C26 server-default walkers (pure, vocabulary-free). The live-control gate and the key predicate stay in
 * `tenancy-visibility.ts` (`serverDefaultedEnums`); this module only enumerates sent tokens, unsent enum pairs, and
 * strips matched pairs.
 */

/** C26: digit-free enum; boolean text is a flag. */
const ENUM_RE = /^[A-Za-z][A-Za-z_-]{0,47}$/,
  LINK_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/)/i
export const isEnumShaped = (v: string): boolean => ENUM_RE.test(v)
export const nk = (k: string): string => k.toLowerCase().replace(/[^a-z0-9]/g, '')
export const pk = (k: string, v: string): string => `${nk(k)}\u0000${v}`
const isBoolText = (v: string): boolean => {
  try {
    return typeof JSON.parse(v.toLowerCase()) === 'boolean'
  } catch {
    return false
  }
}
/** Every key/scalar sent; `false` when deep. */
export function collectSent(n: unknown, out: Set<string>, d = 0): boolean {
  if (d > 8) return false
  if (n === null || typeof n !== 'object')
    return n === null || n === undefined || Boolean(out.add(nk(String(n))))
  return Object.entries(n).every(
    ([k, v]) => (Array.isArray(n) || out.add(nk(k))) && collectSent(v, out, d + 1),
  )
}
/**
 * Unsent enums under `defaultable` keys (`anc`: ancestor object keys); a pair refused at ANY site is dropped (the strip
 * is pair-wide); `false` if deep or unsent links.
 */
export function collectDefaults(
  n: unknown,
  sent: ReadonlySet<string>,
  out: Set<string>,
  defaultable: (k: string, v: string, anc: readonly string[]) => boolean,
): boolean {
  const veto = new Set<string>()
  const ok = walkDefaults(n, sent, out, veto, defaultable, [], 0)
  for (const p of veto) out.delete(p)
  return ok
}
function walkDefaults(
  n: unknown,
  sent: ReadonlySet<string>,
  out: Set<string>,
  veto: Set<string>,
  defaultable: (k: string, v: string, anc: readonly string[]) => boolean,
  anc: readonly string[],
  d: number,
): boolean {
  if (d > 8) return false
  return (
    !n ||
    typeof n !== 'object' ||
    Object.entries(n).every(([k, v]) => {
      const at = Array.isArray(n) ? anc : [...anc, k]
      if (typeof v !== 'string') return walkDefaults(v, sent, out, veto, defaultable, at, d + 1)
      if (sent.has(nk(v))) return true
      if (LINK_RE.test(v.trim())) return false
      if (!Array.isArray(n) && ENUM_RE.test(v) && !isBoolText(v) && !sent.has(nk(k)))
        (defaultable(k, v, anc) ? out : veto).add(pk(k, v))
      return true
    })
  )
}
export function stripWhere(n: unknown, drop: (k: string, v: unknown) => boolean, d = 0): unknown {
  if (d > 8 || !n || typeof n !== 'object') return n
  if (Array.isArray(n)) return n.map(x => stripWhere(x, drop, d + 1))
  return Object.fromEntries(
    Object.entries(n)
      .filter(([k, v]) => !drop(k, v))
      .map(([k, v]) => [k, stripWhere(v, drop, d + 1)]),
  )
}
