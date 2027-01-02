/**
 * Compile-time suite for why a row has no proven owner (type-only; never executed). Only three reasons can answer that;
 * a reason about the request or the row (`row_absent`) is for adoption alone, and a reader must name all three.
 */
import type {
  OwnerAnchors,
  Ownership,
  Refusal,
} from '../../src/server/runtime/lab/lab-db-row-ownership.ts'

type Refused = Extract<Ownership, { kind: 'refused' }>

export const adoption: Refusal = { reason: 'row_absent' }
export const foreign: Refused = { kind: 'refused', reason: 'owner_fk_foreign' }
export const foreignAnchors: OwnerAnchors = {
  kind: 'refused',
  refusal: { reason: 'owner_fk_foreign' },
}

// @ts-expect-error `row_absent` is no ownership answer
export const absent: Refused = { kind: 'refused', reason: 'row_absent' }
export const absentAnchors: OwnerAnchors = {
  kind: 'refused',
  // @ts-expect-error `row_absent` is no ownership answer
  refusal: { reason: 'row_absent' },
}

export function complete(refused: Refused): string {
  switch (refused.reason) {
    case 'owner_identity_unresolved':
      return refused.identityReason
    case 'owner_fk_unproven':
      return refused.unprovenReason
    case 'owner_fk_foreign':
      return refused.reason
    default: {
      const rest: never = refused
      return rest
    }
  }
}

export function withoutForeign(refused: Refused): string {
  switch (refused.reason) {
    case 'owner_identity_unresolved':
      return refused.identityReason
    case 'owner_fk_unproven':
      return refused.unprovenReason
    default: {
      // @ts-expect-error `owner_fk_foreign` is unanswered
      const rest: never = refused
      return rest
    }
  }
}
