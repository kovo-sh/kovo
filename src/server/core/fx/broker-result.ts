/**
 * fx-4 — typed `Result<T, BrokerRejection>` at broker admission seams.
 *
 * Internal admission helpers return a tagged `BrokerRejection` instead of throwing, so callers can
 * branch on `kind` without `instanceof` chains. Public broker-facing signatures stay unchanged:
 * the seam owner converts an `Err` back into its existing exception via `unwrapOrThrow`.
 */
export type BrokerRejectionKind = 'denied' | 'approval_required'

export interface BrokerRejection {
  readonly kind: BrokerRejectionKind
  readonly message: string
  readonly meta?: Readonly<Record<string, number | string | boolean>>
}
