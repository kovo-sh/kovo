/**
 * The one record shape wire / form / param keys fold into (`layer: verify`, pure leaf): a null-prototype record, so a
 * key the sender chose (`__proto__`, `constructor`, `toString`) is an own property like any other. On a plain `{}` a
 * `__proto__` write is swallowed by the inherited setter and an unsent `constructor` reads `Object.prototype`'s.
 * Guard: `scripts/static-invariants/no-plain-object-wire-key-fold.mts`.
 */

/** An empty null-prototype record for sender-chosen keys. */
export const wireKeyRecord = <V>(): Record<string, V> => Object.create(null) as Record<string, V>

/** Ordered wire pairs folded into one record: a key sent more than once keeps every value, in order. */
export function foldWirePairs(
  pairs: Iterable<readonly [string, string]>,
): Record<string, string | string[]> {
  const out = wireKeyRecord<string | string[]>()
  for (const [k, v] of pairs) {
    const prev = out[k]
    out[k] = prev === undefined ? v : [...(Array.isArray(prev) ? prev : [prev]), v]
  }
  return out
}
