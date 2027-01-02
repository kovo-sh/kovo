/**
 * Compile-time suite for the hold a hop of a proof round asks for (type-only; never executed): the answer may be a refusal,
 * so it is no hold until the caller has checked it. Checked by `tsconfig.json` and `tsconfig.strict.json`.
 */
import { isErr } from '../../src/server/core/fx/result.ts'
import type {
  DbBracketQuiesceCursor,
  openDbBracketCursor,
} from '../../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import type {
  admitRoundHop,
  ProveHopQuiesce,
} from '../../src/server/verify/coding-prove/prove-round-quiesce.ts'

declare const admission: Awaited<ReturnType<typeof admitRoundHop>>
declare const cursor: Awaited<ReturnType<typeof openDbBracketCursor>>

export function checkedAdmission(): ProveHopQuiesce | null {
  return isErr(admission) ? null : admission.value
}

export function checkedCursor(): DbBracketQuiesceCursor | null {
  return isErr(cursor) ? null : cursor.value
}

// @ts-expect-error a refusal is no admission
export const uncheckedAdmission: ProveHopQuiesce = admission
// @ts-expect-error the admission is read only once the refusal is ruled out
export const admissionOfRefusal: ProveHopQuiesce = admission.value
// @ts-expect-error a refusal is no open database window
export const uncheckedCursor: DbBracketQuiesceCursor = cursor
// @ts-expect-error the cursor is read only once the refusal is ruled out
export const cursorOfRefusal: DbBracketQuiesceCursor = cursor.value
