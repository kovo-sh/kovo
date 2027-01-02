/**
 * Compile-time contract (type-only; never executed; checked by `tsconfig.json`): a reader that spells out every
 * `AuthorityAnswer` does not compile once it leaves out the answer with only errors, or the cut one. If either is ever
 * folded into `served`, the directives go unused and `tsc` fails with TS2578.
 */
import type { AuthorityAnswer } from '../../src/server/verify/policy-corroboration/authority-flips.ts'

export function withoutTheErrorsOnlyAnswer(answer: AuthorityAnswer): boolean {
  switch (answer) {
    case 'served':
    case 'served_unread':
      return true
    case 'refused':
    case 'anonymous_401':
    case 'missing':
      return false
    default: {
      // @ts-expect-error the answer with only errors is not decided
      const exhaustive: never = answer
      return exhaustive
    }
  }
}

export function withoutTheCutAnswer(answer: AuthorityAnswer): boolean {
  switch (answer) {
    case 'served':
      return true
    case 'served_no_data':
    case 'refused':
    case 'anonymous_401':
    case 'missing':
      return false
    default: {
      // @ts-expect-error the cut answer is not decided
      const exhaustive: never = answer
      return exhaustive
    }
  }
}
