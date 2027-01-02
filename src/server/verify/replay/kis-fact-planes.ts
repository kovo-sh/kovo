/** How a recorded arm's header map and order stamps read as the planes of a `KisFact`. Pure, zero I/O. */
import type { WireHeadersLike } from '../../kernel/wire-leaves.ts'
import type { KisFact } from './kernel-input-snapshot.ts'

/**
 * A recorded wire header map as a single-value `HeaderBag`: a list value is combined with `, ` (RFC 9110 field
 * combination), except a repeated singleton `Location` (an ambiguous redirect target), which is left out (fail closed).
 * An unrecorded value stays a `null` marker. `KisFact` declares strings, like the kernel's own exchange inputs, whose
 * readers check each value at run time and take a non-string one as a partly recorded plane: hence the cast.
 */
export function headerBagOf(h: WireHeadersLike | null | undefined): KisFact['requestHeaders'] {
  if (h === null || h === undefined) return undefined
  const out = new Map<string, string | null>()
  for (const [name, value] of Object.entries(h)) {
    if (typeof value === 'string') out.set(name, value)
    else if (!Array.isArray(value) || value.some(x => typeof x !== 'string')) out.set(name, null)
    else if (value.length === 1 || name.toLowerCase() !== 'location')
      out.set(name, value.join(', '))
  }
  return Object.fromEntries(out) as KisFact['requestHeaders']
}

export const orderOf = (e: {
  readonly sentOrder?: number | null | undefined
  readonly doneOrder?: number | null | undefined
}) => ({
  ...(typeof e.sentOrder === 'number' ? { sentOrder: e.sentOrder } : {}),
  ...(typeof e.doneOrder === 'number' ? { doneOrder: e.doneOrder } : {}),
})
