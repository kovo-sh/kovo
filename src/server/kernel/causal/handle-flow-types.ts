/**
 * PGI W1.7: the types-only leaf shared by the bearer handle-flow cone (`./handle-flow.ts`) and its pure discharges
 * (`./handle-flow-discharges.ts`), so a discharge reads a presented token's plane without an import cycle.
 *
 * Types only: no runtime code, no I/O.
 */
import type { WirePlane } from './wire-value-planes.ts'

/** A presented value no discharge cleared, at its request coordinate. */
export interface PresentedToken {
  readonly plane: WirePlane
  readonly key: string
  readonly token: string
}
