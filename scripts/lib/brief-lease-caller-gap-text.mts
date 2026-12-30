/** What the lease caller-gap advisory (brief-lease-caller-gap.mts) answers, and its printed line. No imports. */

export const LEASE_CALLER_GAP_WARNING = 'LEASE_CALLER_GAP_WARNING'

export type LeaseCallerGap = {
  /** `describeDeliverableRule` of the `must_not_exist` rule. */
  readonly rule: string
  /** Direct callers outside the lease, sorted. */
  readonly unleased: readonly string[]
  /** The subset of `unleased` inside the hard kernel / parity fence. */
  readonly fenced: readonly string[]
}

export type LeaseCallerGapScan =
  | { readonly kind: 'skipped'; readonly reason: 'no_deletion_rules' | 'empty_lease' }
  | { readonly kind: 'unavailable'; readonly message: string }
  | { readonly kind: 'scanned'; readonly gaps: readonly LeaseCallerGap[] }

/** One advisory line per gap: `LEASE_CALLER_GAP_WARNING <rule>: N unleased direct caller(s): ... [hard-fenced: ...]`. */
export function formatLeaseCallerGap(gap: LeaseCallerGap): string {
  const fenced = gap.fenced.length
    ? ` hard-fenced (kernel/parity, needs an explicit lease): ${gap.fenced.join(', ')}`
    : ''
  return (
    `${LEASE_CALLER_GAP_WARNING} ${gap.rule}: ${gap.unleased.length} unleased direct caller(s): ` +
    `${gap.unleased.join(', ')}${fenced}`
  )
}
