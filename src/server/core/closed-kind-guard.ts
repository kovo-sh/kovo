/**
 * Runtime gate of an untrusted record (a persisted capsule, a JSON payload) against a closed discriminated union. The
 * arm table is total over the union's tags at compile time, so an arm added to the union fails to compile here instead
 * of falling into a `default: return false` that silently refuses every recorded value of it. At runtime an unknown,
 * absent or non-string tag is refused (fail closed), and only the table's own keys count (never a prototype member).
 */
export type ClosedKindArms<K extends string> = {
  readonly [Tag in K]: (v: Record<string, unknown>) => boolean
}

export function closedKindGuard<K extends string>(
  discriminant: string,
  arms: ClosedKindArms<K>,
): (v: unknown) => boolean {
  return v => {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) return false
    const rec = v as Record<string, unknown>
    const tag = rec[discriminant]
    return typeof tag === 'string' && Object.hasOwn(arms, tag) && arms[tag as K](rec)
  }
}
