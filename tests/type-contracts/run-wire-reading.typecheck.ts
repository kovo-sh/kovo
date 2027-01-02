/**
 * Compile-time contract (type-only; never executed; checked by `tsconfig.json`): a reader that spells out every
 * `WireReading` does not compile once it leaves out the cut answer, and the reading never collapses into a neighbour. If
 * the reading is ever dropped, the directives go unused and `tsc` fails with TS2578.
 */
import type { WireReading } from '../../src/server/verify/leads/run-wire-rows.ts'
import type { IdentityNaming } from '../../src/server/boundary/transport/persona-identity-reads.ts'

export function everyReading(reading: WireReading): boolean {
  switch (reading) {
    case 'served':
    case 'served_unread':
      return true
    case 'unanswered':
    case 'refused':
    case 'refused_document':
    case 'login':
    case 'other':
      return false
    default: {
      const exhaustive: never = reading
      return exhaustive
    }
  }
}

export function withoutTheCutAnswer(reading: WireReading): boolean {
  switch (reading) {
    case 'served':
      return true
    case 'unanswered':
    case 'refused':
    case 'refused_document':
    case 'login':
    case 'other':
      return false
    default: {
      // @ts-expect-error the cut answer is not decided
      const exhaustive: never = reading
      return exhaustive
    }
  }
}

export function withoutTheDoubt(naming: IdentityNaming): boolean {
  switch (naming) {
    case 'names':
      return true
    case 'names_nobody':
      return false
    default: {
      // @ts-expect-error a page or an answer nobody could read is not decided
      const exhaustive: never = naming
      return exhaustive
    }
  }
}
