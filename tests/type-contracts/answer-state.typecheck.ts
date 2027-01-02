/**
 * Compile-time contract (type-only; never executed; checked by `tsconfig.json`): nobody takes the leaves of a later read
 * without asking first whether it showed a state, and an unread answer always says why. If a kind is ever dropped, the
 * directives go unused and `tsc` fails with TS2578.
 */
import type { MadeIds } from '../../src/server/verify/policy-corroboration/record-id-handover.ts'
import type { StateReading } from '../../src/server/verify/policy-corroboration/wire-facts.ts'

// @ts-expect-error the answer may hold only errors, or may not have been read
export const leavesUnasked = (shown: StateReading) => shown.leaves

export function leavesOfEveryKind(shown: StateReading): readonly unknown[] {
  switch (shown.kind) {
    case 'state':
      return shown.leaves
    case 'no_state':
      // @ts-expect-error an answer with only errors shows no state
      return shown.leaves
    case 'unread':
      // @ts-expect-error nobody read this answer
      return shown.leaves
    default: {
      const exhaustive: never = shown
      return exhaustive
    }
  }
}

export function withoutTheErrors(shown: StateReading): boolean {
  switch (shown.kind) {
    case 'state':
      return true
    case 'unread':
      return false
    default: {
      // @ts-expect-error an answer with only errors is not decided
      const exhaustive: never = shown
      return exhaustive
    }
  }
}

// @ts-expect-error an unread answer names its cause
export const unreadWithoutCause: StateReading = { kind: 'unread' }

// @ts-expect-error an answer nobody read does not say that nothing was made
export const idsUnasked = (made: MadeIds) => made.ids
