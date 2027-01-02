/**
 * One reading of a recorded fact, decoded once however many pairs of facts it is compared in. Facts are immutable, so a
 * reading never goes stale; it is held under the fact object alone, so it goes when the capsule or run that holds the
 * fact does. A throw is not kept.
 */
import type { KisFact } from '../replay/kernel-input-snapshot.ts'

export function perFact<T>(read: (f: KisFact) => T): (f: KisFact) => T {
  const readings = new WeakMap<KisFact, { readonly value: T }>()
  return f => {
    const known = readings.get(f)
    if (known !== undefined) return known.value
    const value = read(f)
    readings.set(f, { value })
    return value
  }
}
