/**
 * Job keys that do nothing any more. They named an exception from a check removed on 2027-01-01. Job files written before
 * then may still carry them, so they are accepted with any value and dropped.
 */
export const RETIRED_JOB_KEYS = ['systemicRedesign', 'emergency', 'emergencyRef'] as const

/** One line naming the retired keys that the entries of a job file still carry, or null. */
export function retiredJobKeysLine(entries: unknown): string | null {
  if (!Array.isArray(entries)) return null
  const found = RETIRED_JOB_KEYS.filter(key =>
    entries.some(e => typeof e === 'object' && e !== null && Object.hasOwn(e, key)),
  )
  if (found.length === 0) return null
  return `[kovo-dispatch] RETIRED_JOB_KEYS ${found.join(', ')}: these do nothing any more and can be removed`
}
