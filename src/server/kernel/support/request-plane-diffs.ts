/**
 * Pure request-plane value diffs shared by the one control / readback pairing primitive (`evidence-binding.ts`
 * `sameTargetExceptValue`): RFC 3986 unreserved-escape folding, key-sorted query / urlencoded pairs, and scalar JSON
 * leaf diffs over one shape (exact wire numerals, masked leaves never equal). Pure and synchronous.
 */
import { isMaskedWireValue } from './request-credentials.ts'

/** R3-05: decodes only `%XX` escapes of RFC 3986 unreserved chars (equal in every decoder); `+` stays raw (never `%20`). */
export function foldUnreservedEscapes(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const hex = s[i] === '%' ? s.slice(i + 1, i + 3) : ''
    const ch = hex.length === 2 ? String.fromCharCode(Number(`0x${hex}`)) : ''
    const alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
    if (ch && (alnum || '-._~'.includes(ch))) {
      out += ch
      i += 2
    } else out += s[i]
  }
  return out
}

/**
 * `key=value` pairs of a query / urlencoded body stably sorted by key (repeated keys keep their wire order). Only
 * unreserved escapes fold ({@link foldUnreservedEscapes}): `+` vs `%20` read differently across servers, never equal.
 */
export function sortedPairs(text: string): (readonly [string, string])[] {
  const pairs = text.split('&').map(raw => {
    const seg = foldUnreservedEscapes(raw)
    const eq = seg.indexOf('=')
    return eq < 0 ? ([seg, ''] as const) : ([seg.slice(0, eq), seg.slice(eq)] as const)
  })
  return pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

/** The request-target's query pairs (`[]` when it carries no `?`). */
export function sortedQuery(pathAndQuery: string): (readonly [string, string])[] {
  const at = pathAndQuery.indexOf('?')
  return at < 0 ? [] : sortedPairs(pathAndQuery.slice(at + 1))
}

/** Differing values of two key-aligned pair lists (`null` = a key or arity differs: another request). */
export function pairValueDiffs(
  a: readonly (readonly [string, string])[],
  b: readonly (readonly [string, string])[],
): number | null {
  if (a.length !== b.length) return null
  let diffs = 0
  for (let i = 0; i < a.length; i++) {
    if (a[i]![0] !== b[i]![0]) return null
    if (a[i]![1] !== b[i]![1]) diffs += 1
  }
  return diffs
}

const isJsonContainer = (v: unknown): v is object => typeof v === 'object' && v !== null

/** RFC 6901 pointer token of one object key / array index (`parseWireJsonText`'s `exactNumerals` keys). */
const pointerToken = (k: string): string => `/${k.replaceAll('~', '~0').replaceAll('/', '~1')}`

/** No exact-numeral side table: every number leaf is exactly its double (a decoded record, never wire text). */
const NO_EXACT_NUMERALS: ReadonlyMap<string, string> = new Map()

/**
 * Differing scalar leaves of two JSON values of one shape (`null` = keys, arity or container shape differ, or a leaf is
 * masked). c60-80c664c601: a numeral the IEEE-754 double cannot carry (`9007199254740993`) compares by its exact wire
 * text from `exactNumerals` (JSON pointer -> verbatim numeral), never as the double it rounds to.
 */
export function jsonLeafDiffs(
  a: unknown,
  b: unknown,
  exactA: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
  exactB: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
): number | null {
  const stack: [unknown, unknown, string][] = [[a, b, '']]
  let diffs = 0
  while (stack.length > 0) {
    const [x, y, at] = stack.pop()!
    if (!isJsonContainer(x) || !isJsonContainer(y)) {
      if (isJsonContainer(x) || isJsonContainer(y)) return null
      // c60-80c664c601 G8: a masked / redacted placeholder leaf hides the wire value, so it equals nothing.
      if ([x, y].some(v => typeof v === 'string' && isMaskedWireValue(v))) return null
      const [ex, ey] = [exactA.get(at), exactB.get(at)]
      if (x !== y || ex !== ey) diffs += 1
      continue
    }
    if (Array.isArray(x) !== Array.isArray(y)) return null
    const [kx, ky] = [Object.keys(x).sort(), Object.keys(y).sort()]
    if (kx.length !== ky.length || kx.some((k, i) => k !== ky[i])) return null
    for (const k of kx)
      stack.push([
        (x as Record<string, unknown>)[k],
        (y as Record<string, unknown>)[k],
        at + pointerToken(k),
      ])
  }
  return diffs
}

/**
 * systemic-26480daf7e: `outer` carries every key path of `inner` (one reading each) with the same container kind at
 * every step; `outer` may add object keys (the accepted CSRF control's own anti-forgery body field), never array
 * elements (c60-8c7ee98750: every array keeps `inner`'s arity, so no second object id rides a list). A denied control
 * binds the probe's body exactly instead (`denied-control-body.ts`). `values: 'equal'` also binds every `inner` scalar
 * leaf to `outer`'s exactly (exact wire numerals from `exactOuter` / `exactInner`; a masked leaf equals nothing);
 * `'free'` leaves them free. A container where `inner` holds a scalar (or the reverse) or a missing key never covers.
 */
export function jsonShapeCovers(
  outer: unknown,
  inner: unknown,
  values: 'equal' | 'free',
  exactOuter: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
  exactInner: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
): boolean {
  const stack: [unknown, unknown, string][] = [[outer, inner, '']]
  while (stack.length > 0) {
    const [o, i, at] = stack.pop()!
    if (!isJsonContainer(i)) {
      if (isJsonContainer(o)) return false
      if (values === 'free') continue
      if ([o, i].some(v => typeof v === 'string' && isMaskedWireValue(v))) return false
      if (o !== i || exactOuter.get(at) !== exactInner.get(at)) return false
      continue
    }
    if (!isJsonContainer(o) || Array.isArray(o) !== Array.isArray(i)) return false
    if (Array.isArray(o) && o.length !== (i as readonly unknown[]).length) return false
    for (const k of Object.keys(i)) {
      if (!Object.hasOwn(o, k)) return false
      const [ov, iv] = [(o as Record<string, unknown>)[k], (i as Record<string, unknown>)[k]]
      stack.push([ov, iv, at + pointerToken(k)])
    }
  }
  return true
}

/**
 * Every pair of `inner` appears in `outer` at least as often (repeated keys count): by key alone (`values: 'free'`) or
 * by exact `key=value` (`'equal'`; a masked value equals nothing).
 */
export function pairKeysCover(
  outer: readonly (readonly [string, string])[],
  inner: readonly (readonly [string, string])[],
  values: 'equal' | 'free',
): boolean {
  if (values === 'equal' && [...outer, ...inner].some(([, v]) => isMaskedWireValue(v))) return false
  const keyOf = ([k, v]: readonly [string, string]): string => (values === 'equal' ? `${k}${v}` : k)
  const counts = new Map<string, number>()
  for (const p of outer) counts.set(keyOf(p), (counts.get(keyOf(p)) ?? 0) + 1)
  for (const p of inner) {
    const left = counts.get(keyOf(p)) ?? 0
    if (left === 0) return false
    counts.set(keyOf(p), left - 1)
  }
  return true
}
