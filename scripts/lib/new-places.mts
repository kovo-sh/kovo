/**
 * Which places of a changed tree its base does not have: the shared comparison of the rules that judge only what a change
 * ADDS (`scripts/static-invariants/no-internal-mocks.mts`, `no-answer-from-catch.mts`).
 */
export interface Place {
  readonly kind: string
  /** The place without white space ({@link placeCode}). */
  readonly code: string
  readonly path: string
}

/** Without white space, and without the trailing comma the formatter adds when it breaks a line. */
export const placeCode = (text: string): string =>
  text.replace(/\s+/g, '').replace(/,(?=[)\]}])/g, '')

/**
 * The places of `now` that pair with no place of `was`: by code in the same file, by code anywhere (moved), then by file
 * alone (edited where it stands).
 */
export function newPlaces<P extends Place>(now: readonly P[], was: readonly P[]): readonly P[] {
  let fresh = now
  let spare = was
  const pairings: ((p: P) => string)[] = [
    p => `${p.kind}\0${p.code}\0${p.path}`,
    p => `${p.kind}\0${p.code}`,
    p => `${p.kind}\0${p.path}`,
  ]
  for (const keyOf of pairings) {
    const pool = Map.groupBy(spare, keyOf)
    fresh = fresh.filter(p => pool.get(keyOf(p))?.shift() === undefined)
    spare = [...pool.values()].flat()
  }
  return fresh
}
