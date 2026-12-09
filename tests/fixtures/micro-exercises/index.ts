/** Registry of the 5 paired vuln / clean-twin loopback micro-app recall exercises (`scripts/run-micro-exercises.ts`). */
import { ex1TwoStepOobJson } from './ex1-two-step-oob-json.ts'
import { ex2QueryBooleanDiff } from './ex2-query-boolean-diff.ts'
import { ex3CrossOrgWriteAuthTrap } from './ex3-cross-org-write-auth-trap.ts'
import { ex4SecondaryParamTemplate } from './ex4-secondary-param-template.ts'
import { ex5UnauthUploadAndRbacTwin } from './ex5-unauth-upload-and-rbac-twin.ts'
import type { MicroExercise } from './types.ts'

export const MICRO_EXERCISES: readonly MicroExercise[] = [
  ex1TwoStepOobJson,
  ex2QueryBooleanDiff,
  ex3CrossOrgWriteAuthTrap,
  ex4SecondaryParamTemplate,
  ex5UnauthUploadAndRbacTwin,
]

/** Short selector (`ex3`) of an exercise id (`ex3-cross-org-write-auth-trap`). */
export const exerciseKey = (ex: MicroExercise): string => ex.id.split('-')[0]!

/** Resolve `ex1,ex3` / full ids; throws on an unknown or duplicate selector. */
export function selectExercises(selectors: readonly string[]): MicroExercise[] {
  const picked: MicroExercise[] = []
  for (const raw of selectors) {
    const sel = raw.trim()
    const ex = MICRO_EXERCISES.find(e => e.id === sel || exerciseKey(e) === sel)
    if (!ex)
      throw new Error(
        `unknown exercise '${sel}' (known: ${MICRO_EXERCISES.map(exerciseKey).join(', ')})`,
      )
    if (picked.includes(ex)) throw new Error(`exercise '${sel}' selected twice`)
    picked.push(ex)
  }
  return picked
}
